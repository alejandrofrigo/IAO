from __future__ import annotations

import asyncio
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.libp2p_federation import (
    PROTOCOL_ID,
    open_verified_stream,
    _hello,
    _node_identity,
    _verify_document,
)


def test_native_protocol_hello_binds_signed_identity_to_libp2p_peer():
    key = Ed25519PrivateKey.generate()
    peer_id = "12D3KooWNativePeerExample"
    hello = _hello(key, peer_id, ["llm.reasoning", "knowledge.search"], "a" * 64)
    verified = _verify_document(hello, expected_peer_id=peer_id)
    assert verified["node_id"] == _node_identity(key)[0]
    assert verified["transport"] == "libp2p"
    assert verified["protocol"] == PROTOCOL_ID
    assert verified["consent"] is True
    assert verified["capabilities"] == ["knowledge.search", "llm.reasoning"]


def test_native_protocol_rejects_transport_identity_mismatch():
    key = Ed25519PrivateKey.generate()
    hello = _hello(key, "peer-claimed-in-signature", [], "b" * 64)
    with pytest.raises(ValueError, match="P2P_TRANSPORT_IDENTITY_MISMATCH"):
        _verify_document(hello, expected_peer_id="different-authenticated-peer")


def test_native_protocol_rejects_tampered_capabilities():
    key = Ed25519PrivateKey.generate()
    hello = _hello(key, "peer-1", ["knowledge.search"], "c" * 64)
    hello["capabilities"] = ["admin.execute"]
    with pytest.raises(ValueError, match="P2P_HANDSHAKE_SIGNATURE_INVALID"):
        _verify_document(hello, expected_peer_id="peer-1")


def test_native_protocol_rejects_missing_consent():
    key = Ed25519PrivateKey.generate()
    hello = _hello(key, "peer-1", [], "d" * 64)
    hello["consent"] = False
    # Re-signing a refusal must still not result in trust.
    from omega.libp2p_federation import _sign_document
    unsigned = {k: v for k, v in hello.items() if k != "signature"}
    refusal = _sign_document(key, unsigned)
    with pytest.raises(ValueError, match="P2P_REMOTE_CONSENT_MISSING"):
        _verify_document(refusal, expected_peer_id="peer-1")


def test_signed_transport_hello_can_be_verified_without_membership_consent():
    key = Ed25519PrivateKey.generate()
    hello = _hello(
        key, "peer-1", ["interop.negotiate"], "d" * 64,
        challenge="e" * 64, consent=False,
    )
    verified = _verify_document(
        hello, expected_peer_id="peer-1", expected_challenge="e" * 64,
        require_consent=False,
    )
    assert verified["verified"] is True
    assert verified["consent"] is False
    with pytest.raises(ValueError, match="P2P_REMOTE_CONSENT_MISSING"):
        _verify_document(hello, expected_peer_id="peer-1")


def test_native_protocol_rejects_wrong_challenge():
    key = Ed25519PrivateKey.generate()
    hello = _hello(key, "peer-1", [], "e" * 64, challenge="f" * 64)
    with pytest.raises(ValueError, match="P2P_CHALLENGE_MISMATCH"):
        _verify_document(hello, expected_peer_id="peer-1", expected_challenge="0" * 64)


def test_native_protocol_rejects_expired_timestamp():
    key = Ed25519PrivateKey.generate()
    hello = _hello(key, "peer-1", [], "1" * 64)
    hello["timestamp"] = time.time() - 1000
    from omega.libp2p_federation import _sign_document
    unsigned = {k: v for k, v in hello.items() if k != "signature"}
    stale = _sign_document(key, unsigned)
    with pytest.raises(ValueError, match="P2P_HANDSHAKE_TIMESTAMP_INVALID"):
        _verify_document(stale, expected_peer_id="peer-1")


def test_native_dial_requires_explicit_local_consent():
    async def attempt():
        await open_verified_stream(
            None, None, Ed25519PrivateKey.generate(), [], consent=False,
        )

    with pytest.raises(ValueError, match="P2P_LOCAL_CONSENT_REQUIRED"):
        asyncio.run(attempt())



def test_protocol_registration_wires_persistent_edge_admission_registry(tmp_path):
    from omega.edge_admission import EdgeAdmissionRegistry
    from omega.libp2p_federation import register_protocol

    class Host:
        def set_stream_handler(self, protocol, handler):
            self.protocol = protocol
            self.handler = handler

    host = Host()
    registry = EdgeAdmissionRegistry(tmp_path / "nodes.sqlite3")
    register_protocol(
        host, Ed25519PrivateKey.generate(),
        ["edge.resource.offer"], consent=True,
        admission_registry=registry,
    )
    assert host.protocol == PROTOCOL_ID
    assert callable(host.handler)


def test_resource_offer_sender_requires_local_consent():
    from omega.libp2p_federation import submit_resource_offer

    with pytest.raises(ValueError, match="CONSENT_REQUIRED"):
        asyncio.run(submit_resource_offer(
            None, None, Ed25519PrivateKey.generate(), [],
            {"consent": False}, consent=False,
        ))



def test_authenticated_libp2p_stream_admits_signed_resource_offer(tmp_path):
    import json
    import sys
    from contextlib import nullcontext
    from types import SimpleNamespace
    from omega.edge_admission import EdgeAdmissionRegistry, create_resource_offer
    from omega.libp2p_federation import (
        _canonical, _hello, make_stream_handler,
    )

    remote_key = Ed25519PrivateKey.generate()
    local_key = Ed25519PrivateKey.generate()
    remote_peer = "remote-peer-verified"
    local_peer = "local-peer-verified"
    offer = create_resource_offer(
        remote_key, role="storage", storage_bytes=4096,
        consent=True, lease_seconds=600,
    )
    hello = _hello(
        remote_key, remote_peer, ["edge.resource.offer"],
        "a" * 64, consent=True,
    )
    request = {"type": "edge.resource.offer", "request_id": "req-1", "offer": offer}
    incoming = b"".join(
        len(raw).to_bytes(4, "big") + raw
        for raw in (_canonical(hello), _canonical(request))
    )

    class Stream:
        def __init__(self):
            self.buffer = incoming
            self.writes = []
            self.muxed_conn = SimpleNamespace(peer_id=remote_peer)

        async def read(self, count):
            chunk, self.buffer = self.buffer[:count], self.buffer[count:]
            return chunk

        async def write(self, data):
            self.writes.append(data)

        async def close(self):
            return None

    class Host:
        def get_id(self):
            return local_peer

    # Inject a no-op Trio timeout scope: exercise protocol framing without optional libp2p deps.
    sys.modules["trio"] = SimpleNamespace(fail_after=lambda _seconds: nullcontext())
    registry = EdgeAdmissionRegistry(tmp_path / "admission.sqlite3")
    handler = make_stream_handler(
        Host(), local_key, ["edge.resource.offer"],
        consent=True, admission_registry=registry,
    )
    stream = Stream()
    asyncio.run(handler(stream))
    assert len(stream.writes) == 2
    response_raw = stream.writes[-1][4:]
    response = json.loads(response_raw)
    assert response["type"] == "edge.resource.admitted"
    assert response["status"] == "ACTIVE_LIMITED"
    assert registry.get(offer["node_id"])["status"] == "ACTIVE_LIMITED"




def test_edge_revocation_is_signed_bound_and_tamper_resistant():
    from omega.libp2p_federation import (
        create_edge_revocation, verify_edge_revocation,
    )
    owner = Ed25519PrivateKey.generate()
    now = int(time.time())
    document = create_edge_revocation(
        owner, request_id="a" * 32, now=now, nonce="b" * 64,
    )
    public = owner.public_key().public_bytes_raw().hex()
    checked = verify_edge_revocation(
        document, expected_public_key=public, now=now,
    )
    assert checked["ok"] is True
    assert checked["node_id"] == document["node_id"]
    tampered = dict(document)
    tampered["request_id"] = "c" * 32
    with pytest.raises(ValueError, match="EDGE_REVOCATION_SIGNATURE_INVALID"):
        verify_edge_revocation(
            tampered, expected_public_key=public, now=now,
        )
    other = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    with pytest.raises(ValueError, match="EDGE_REVOCATION_SIGNATURE_INVALID"):
        verify_edge_revocation(
            document, expected_public_key=other, now=now,
        )



def test_revoked_storage_peer_cannot_receive_new_shard_assignments(tmp_path):
    from omega.edge_admission import EdgeAdmissionRegistry, create_resource_offer
    from omega.libp2p_federation import require_active_storage_peer

    storage_peer = Ed25519PrivateKey.generate()
    offer = create_resource_offer(
        storage_peer, role="storage", storage_bytes=8192,
        consent=True, lease_seconds=600,
    )
    registry = EdgeAdmissionRegistry(tmp_path / "storage-peers.sqlite3")
    registry.admit(offer)
    attestation = {"public_key": offer["public_key"]}
    active = require_active_storage_peer(attestation, registry)
    assert active["status"] == "ACTIVE_LIMITED"
    assert active["granted_resources"]["storage_bytes"] == 8192

    assert registry.revoke(offer["node_id"]) is True
    with pytest.raises(ValueError, match="P2P_EDGE_PEER_NOT_AUTHORIZED_FOR_STORAGE"):
        require_active_storage_peer(attestation, registry)


def test_shard_assignment_fails_closed_without_peer_admission():
    from omega.libp2p_federation import require_active_storage_peer

    with pytest.raises(ValueError, match="P2P_EDGE_PEER_ADMISSION_REQUIRED"):
        require_active_storage_peer({"public_key": "00" * 32}, None)


def test_authenticated_peer_accepts_owner_signed_revocation(tmp_path, monkeypatch):
    import json
    import sys
    from contextlib import nullcontext
    from types import SimpleNamespace
    from omega.edge_admission import EdgeAdmissionRegistry, create_resource_offer
    from omega.libp2p_federation import (
        _canonical, _hello, create_edge_revocation, make_stream_handler,
        verify_edge_revocation_receipt,
    )

    owner = Ed25519PrivateKey.generate()
    peer = Ed25519PrivateKey.generate()
    offer = create_resource_offer(owner, role="storage", storage_bytes=4096,
                                  consent=True, lease_seconds=600)
    registry = EdgeAdmissionRegistry(tmp_path / "revocation.sqlite3")
    registry.admit(offer)
    revocation = create_edge_revocation(owner)
    hello = _hello(owner, "owner-peer", ["edge.resource.revoke"],
                   "a" * 64, consent=True)
    request = {"type": "edge.resource.revoke", "revocation": revocation}
    incoming = b"".join(
        len(raw).to_bytes(4, "big") + raw
        for raw in (_canonical(hello), _canonical(request))
    )

    class Stream:
        def __init__(self):
            self.buffer = incoming
            self.writes = []
            self.muxed_conn = SimpleNamespace(peer_id="owner-peer")
        async def read(self, count):
            chunk, self.buffer = self.buffer[:count], self.buffer[count:]
            return chunk
        async def write(self, data):
            self.writes.append(data)
        async def close(self):
            return None

    class Host:
        def get_id(self):
            return "admitting-peer"

    monkeypatch.setitem(sys.modules, "trio",
                        SimpleNamespace(fail_after=lambda _seconds: nullcontext()))
    handler = make_stream_handler(
        Host(), peer, ["edge.resource.revoke"], consent=True,
        admission_registry=registry,
    )
    stream = Stream()
    asyncio.run(handler(stream))
    response = json.loads(stream.writes[-1][4:])
    assert response["type"] == "edge.resource.revoked"
    verified = verify_edge_revocation_receipt(
        response["receipt"],
        expected_issuer_node_id=_node_identity(peer)[0],
        expected_subject_node_id=offer["node_id"],
        expected_request_id=revocation["request_id"],
    )
    assert verified["status"] == "REVOKED"
    assert registry.get(offer["node_id"])["status"] == "REVOKED"


def test_authenticated_libp2p_stream_stores_and_fetches_opaque_shard(tmp_path, monkeypatch):
    import base64
    import json
    import sys
    from contextlib import nullcontext
    from types import SimpleNamespace
    from omega.edge_replication import (
        EdgeShardReplicationRegistry,
        libp2p_peer_id_from_public_key,
    )
    from omega.edge_shards import build_encrypted_shards
    from omega.libp2p_federation import _canonical, _hello, make_stream_handler

    remote_key = Ed25519PrivateKey.generate()
    local_key = Ed25519PrivateKey.generate()
    remote_peer = libp2p_peer_id_from_public_key(
        remote_key.public_key().public_bytes_raw()
    )
    local_peer = libp2p_peer_id_from_public_key(
        local_key.public_key().public_bytes_raw()
    )
    public = remote_key.public_key().public_bytes_raw()
    manifest, shards = build_encrypted_shards(
        b"encrypted peer-to-peer shard" * 100,
        encryption_key=b"Z" * 32, signing_key=remote_key, chunk_bytes=1024,
    )
    # No out-of-band author-key pin is installed. The admitted sender is
    # authenticated by the bilateral ledger; the manifest verifies its own
    # independent author signature.
    registry = EdgeShardReplicationRegistry(
        tmp_path / "replicas", max_bytes=1_000_000, max_shards=100,
        signer_trust=set(),
    )
    monkeypatch.setitem(sys.modules, "trio", SimpleNamespace(fail_after=lambda _seconds: nullcontext()))

    class Stream:
        def __init__(self, request):
            hello = _hello(remote_key, remote_peer, ["edge.shard.store", "edge.shard.fetch"], "a" * 64)
            self.buffer = b"".join(
                len(raw).to_bytes(4, "big") + raw
                for raw in (_canonical(hello), _canonical(request))
            )
            self.writes = []
            self.muxed_conn = SimpleNamespace(peer_id=remote_peer)

        async def read(self, count):
            chunk, self.buffer = self.buffer[:count], self.buffer[count:]
            return chunk

        async def write(self, data):
            self.writes.append(data)

        async def close(self):
            return None

    class Host:
        def get_id(self):
            return local_peer

    from omega.sovereign_peer_cycle import (
        SovereignPeerLedger, create_consent_acceptance, create_consent_offer,
    )
    sovereign_ledger = SovereignPeerLedger(tmp_path / "sovereign-peer-ledger.sqlite3")
    offer = create_consent_offer(
        local_key, sender_peer_id=local_peer, recipient_peer_id=remote_peer,
        capabilities=["federation.message"],
    )
    acceptance = create_consent_acceptance(
        remote_key, offer, responder_peer_id=remote_peer,
    )
    remote_offer = create_consent_offer(
        remote_key, sender_peer_id=remote_peer, recipient_peer_id=local_peer,
        capabilities=["edge.shard.store", "edge.shard.fetch"],
    )
    remote_acceptance = create_consent_acceptance(
        local_key, remote_offer, responder_peer_id=local_peer,
    )
    sovereign_ledger.admit(
        offer, acceptance, local_peer_id=local_peer, remote_peer_id=remote_peer,
    )
    sovereign_ledger.admit_remote_offer(
        remote_offer, remote_acceptance,
        local_peer_id=local_peer, remote_peer_id=remote_peer,
    )
    handler = make_stream_handler(
        Host(), local_key, ["edge.shard.store", "edge.shard.fetch"],
        consent=True, replication_registry=registry,
        sovereign_ledger=sovereign_ledger,
    )
    store_stream = Stream({
        "type": "edge.shard.store", "manifest": manifest, "shard_index": 0,
        "ciphertext": base64.b64encode(shards[0]).decode("ascii"),
    })
    asyncio.run(handler(store_stream))
    receipt = json.loads(store_stream.writes[-1][4:])
    assert receipt["type"] == "edge.shard.receipt", f"storage rejected: {receipt}"
    assert receipt["status"] == "AVAILABLE"
    manifest_id = registry.manifest_id(manifest)

    fetch_stream = Stream({
        "type": "edge.shard.fetch", "manifest_id": manifest_id, "shard_index": 0,
    })
    asyncio.run(handler(fetch_stream))
    fetched = json.loads(fetch_stream.writes[-1][4:])
    assert fetched["type"] == "edge.shard.data"
    assert base64.b64decode(fetched["ciphertext"]) == shards[0]


def test_authenticated_peer_release_install_requires_local_grant(tmp_path, monkeypatch):
    import json
    import sys
    from contextlib import nullcontext
    from types import SimpleNamespace
    from omega.peer_install_authorization import PeerInstallGrantStore
    from omega.libp2p_federation import _canonical, _hello, make_stream_handler
    import omega.peer_release_deployment as deployment

    remote_key = Ed25519PrivateKey.generate()
    local_key = Ed25519PrivateKey.generate()
    remote_public = remote_key.public_key().public_bytes_raw()
    local_public = local_key.public_key().public_bytes_raw()
    store = PeerInstallGrantStore(str(tmp_path / "grants"), local_key)
    grant = store.issue(
        remote_public,
        capabilities=["release.install", "release.activate", "release.restart", "release.receipt.read"],
    )
    monkeypatch.setattr(deployment, "receive_release_bundle", lambda *_args: {
        "status": "STAGED_FOR_LOCAL_SUPERVISOR",
        "manifest_digest": "a" * 64,
        "activation": "PENDING_NODE_LOCAL_SUPERVISOR",
    })
    monkeypatch.setitem(sys.modules, "trio", SimpleNamespace(fail_after=lambda _seconds: nullcontext()))

    remote_peer = "remote-release-peer"
    local_peer = "local-release-peer"
    hello = _hello(remote_key, remote_peer, ["release.install"], "a" * 64)
    request = {"type": "release.install", "request_id": "b" * 32, "bundle": {"grant": grant}}
    incoming = b"".join(
        len(raw).to_bytes(4, "big") + raw
        for raw in (_canonical(hello), _canonical(request))
    )

    class Stream:
        def __init__(self):
            self.buffer = incoming
            self.writes = []
            self.muxed_conn = SimpleNamespace(peer_id=remote_peer)
        async def read(self, count):
            chunk, self.buffer = self.buffer[:count], self.buffer[count:]
            return chunk
        async def write(self, data):
            self.writes.append(data)
        async def close(self):
            return None

    class Host:
        def get_id(self):
            return local_peer

    handler = make_stream_handler(
        Host(), local_key, ["release.install"], consent=True,
        install_grant_store=store, install_state_dir=tmp_path,
    )
    stream = Stream()
    asyncio.run(handler(stream))
    response = json.loads(stream.writes[-1][4:])
    assert response["type"] == "release.install.receipt"
    assert response["status"] == "STAGED_FOR_LOCAL_SUPERVISOR"
    assert response["remote_node_id"] == _node_identity(remote_key)[0]
    assert response["public_key"] == local_public.hex()


def test_public_peer_connection_cycle_rotates_a_bounded_batch(monkeypatch):
    import sys
    from contextlib import nullcontext
    from types import SimpleNamespace
    from omega.libp2p_discovery import connect_discovered_peers

    monkeypatch.setitem(
        sys.modules, "trio",
        SimpleNamespace(fail_after=lambda _seconds: nullcontext()),
    )

    class Peerstore:
        def add_addrs(self, _peer_id, _addresses, _ttl):
            return None

    class Host:
        def __init__(self):
            self.connected = []

        def get_peerstore(self):
            return Peerstore()

        async def connect(self, info):
            self.connected.append(str(info.peer_id))

    host = Host()
    peers = [
        {"peer_id": peer, "multiaddrs": [peer]}
        for peer in ("peer-a", "peer-b", "peer-c")
    ]
    result = asyncio.run(connect_discovered_peers(
        host, peers,
        info_from_p2p_addr=lambda address: SimpleNamespace(
            peer_id=address, addrs=[address],
        ),
        multiaddr_factory=lambda address: address,
        address_validator=lambda _address, expected_peer_id: True,
        limit=2, cursor=1,
    ))

    assert result == {
        "attempted": 2, "connected": 2, "failed": 0,
        "peer_ids": ["peer-b", "peer-c"], "next_cursor": 0,
    }
    assert host.connected == ["peer-b", "peer-c"]


def test_public_peer_connection_cycle_rejects_peer_id_mismatch(monkeypatch):
    import sys
    from contextlib import nullcontext
    from types import SimpleNamespace
    from omega.libp2p_discovery import connect_discovered_peers

    monkeypatch.setitem(
        sys.modules, "trio",
        SimpleNamespace(fail_after=lambda _seconds: nullcontext()),
    )

    class Peerstore:
        def add_addrs(self, _peer_id, _addresses, _ttl):
            return None

    class Host:
        def __init__(self):
            self.connected = []

        def get_peerstore(self):
            return Peerstore()

        async def connect(self, info):
            self.connected.append(str(info.peer_id))

    host = Host()
    result = asyncio.run(connect_discovered_peers(
        host, [{"peer_id": "peer-a", "multiaddrs": ["spoof", "peer-a"]}],
        info_from_p2p_addr=lambda address: SimpleNamespace(
            peer_id=address, addrs=[address],
        ),
        multiaddr_factory=lambda address: address,
        address_validator=lambda _address, expected_peer_id: True,
        limit=1,
    ))

    assert result["attempted"] == 2
    assert result["connected"] == 1
    assert result["failed"] == 1
    assert result["peer_ids"] == ["peer-a"]
    assert host.connected == ["peer-a"]


def test_public_peer_connection_cycle_skips_local_peer_and_bounds_batch(monkeypatch):
    import sys
    from contextlib import nullcontext
    from types import SimpleNamespace
    from omega.libp2p_discovery import connect_discovered_peers

    monkeypatch.setitem(
        sys.modules, "trio",
        SimpleNamespace(fail_after=lambda _seconds: nullcontext()),
    )

    class Peerstore:
        def add_addrs(self, _peer_id, _addresses, _ttl):
            return None

    class Host:
        def __init__(self):
            self.connected = []

        def get_peerstore(self):
            return Peerstore()

        async def connect(self, info):
            self.connected.append(str(info.peer_id))

    host = Host()
    peers = [
        {"peer_id": "self", "multiaddrs": ["self"]},
        {"peer_id": "peer-a", "multiaddrs": ["peer-a"]},
        {"peer_id": "peer-b", "multiaddrs": ["peer-b"]},
    ]
    result = asyncio.run(connect_discovered_peers(
        host, peers,
        info_from_p2p_addr=lambda address: SimpleNamespace(
            peer_id=address, addrs=[address],
        ),
        multiaddr_factory=lambda address: address,
        address_validator=lambda _address, expected_peer_id: True,
        limit=2, local_peer_id="self",
    ))

    assert result["attempted"] == 1
    assert result["connected"] == 1
    assert result["peer_ids"] == ["peer-a"]
    assert host.connected == ["peer-a"]
