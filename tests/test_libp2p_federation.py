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



def test_authenticated_libp2p_stream_admits_signed_resource_offer(tmp_path, monkeypatch):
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
    monkeypatch.setitem(sys.modules, "trio", SimpleNamespace(fail_after=lambda _seconds: nullcontext()))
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
    registry = EdgeShardReplicationRegistry(
        tmp_path / "replicas", max_bytes=1_000_000, max_shards=100,
        signer_trust={public},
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

    handler = make_stream_handler(
        Host(), local_key, ["edge.shard.store", "edge.shard.fetch"],
        consent=True, replication_registry=registry,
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


def test_reasoning_requires_active_explicit_compute_admission(tmp_path):
    from omega.edge_admission import EdgeAdmissionRegistry, create_resource_offer
    from omega.libp2p_federation import require_active_compute_peer

    key = Ed25519PrivateKey.generate()
    offer = create_resource_offer(
        key, role="compute", memory_bytes=4096, cpu_percent=10,
        compute_opt_in=True, consent=True, lease_seconds=600,
    )
    registry = EdgeAdmissionRegistry(tmp_path / "compute-peers.sqlite3")
    with pytest.raises(ValueError, match="P2P_REASONING_PEER_NOT_AUTHORIZED_FOR_COMPUTE"):
        require_active_compute_peer({"public_key": offer["public_key"]}, registry)

    registry.admit(offer)
    attestation = {"public_key": offer["public_key"]}
    admitted = require_active_compute_peer(attestation, registry)
    assert admitted["status"] == "ACTIVE_LIMITED"
    assert admitted["compute_opt_in"] is True
    assert admitted["granted_resources"]["cpu_percent"] == 10

    assert registry.revoke(offer["node_id"]) is True
    with pytest.raises(ValueError, match="P2P_REASONING_PEER_NOT_AUTHORIZED_FOR_COMPUTE"):
        require_active_compute_peer(attestation, registry)


def test_reasoning_admission_rejects_storage_only_offer(tmp_path):
    from omega.edge_admission import EdgeAdmissionRegistry, create_resource_offer
    from omega.libp2p_federation import require_active_compute_peer

    key = Ed25519PrivateKey.generate()
    offer = create_resource_offer(
        key, role="storage", storage_bytes=4096, consent=True,
        lease_seconds=600,
    )
    registry = EdgeAdmissionRegistry(tmp_path / "storage-only.sqlite3")
    registry.admit(offer)
    with pytest.raises(ValueError, match="P2P_REASONING_PEER_NOT_AUTHORIZED_FOR_COMPUTE"):
        require_active_compute_peer({"public_key": offer["public_key"]}, registry)


def test_reasoning_admission_fails_closed_without_registry():
    from omega.libp2p_federation import require_active_compute_peer

    with pytest.raises(ValueError, match="P2P_REASONING_PEER_ADMISSION_REQUIRED"):
        require_active_compute_peer({"public_key": "00" * 32}, None)


def test_local_gpt_reasoning_handler_uses_direct_adapter_without_router(tmp_path, monkeypatch):
    import sys
    from types import SimpleNamespace
    from omega.libp2p_federation import make_local_gpt_reasoning_handler

    calls = []

    class LocalAdapter:
        model_id = "gpt-test-local"

        def chat(self, messages):
            calls.append(messages)
            return "respuesta del motor local"

    async def run_sync(fn, *args):
        return fn(*args)

    monkeypatch.setitem(
        sys.modules, "trio",
        SimpleNamespace(to_thread=SimpleNamespace(run_sync=run_sync)),
    )
    handler = make_local_gpt_reasoning_handler(LocalAdapter())
    result = asyncio.run(handler({"prompt": "razona esto"}))
    assert result == {
        "content": "respuesta del motor local",
        "model": "gpt-test-local",
        "usage": {},
    }
    assert calls == [[{"role": "user", "content": "razona esto"}]]


def test_local_gpt_reasoning_handler_rejects_router_without_chat_method():
    from omega.libp2p_federation import make_local_gpt_reasoning_handler

    with pytest.raises(ValueError, match="P2P_LOCAL_MODEL_ADAPTER_REQUIRED"):
        make_local_gpt_reasoning_handler(None)


def test_reasoning_stream_rejects_when_provider_has_not_opted_into_compute(tmp_path, monkeypatch):
    import json
    import sys
    from contextlib import nullcontext
    from types import SimpleNamespace
    from omega.libp2p_federation import (
        _canonical, _hello, make_stream_handler,
    )

    remote_key = Ed25519PrivateKey.generate()
    local_key = Ed25519PrivateKey.generate()
    remote_peer = "remote-reasoning-peer"
    local_peer = "local-reasoning-peer"
    hello = _hello(remote_key, remote_peer, ["llm.reasoning"], "a" * 64)
    request = {
        "type": "reasoning.request", "request_id": "request-1",
        "capability": "llm.reasoning", "prompt": "hello",
    }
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

    async def forbidden_callback(_request):
        raise AssertionError("provider without compute consent reached local GPT adapter")

    monkeypatch.setitem(
        sys.modules, "trio",
        SimpleNamespace(fail_after=lambda _seconds: nullcontext()),
    )
    handler = make_stream_handler(
        Host(), local_key, ["llm.reasoning"], consent=True,
        local_compute_opt_in=False, reasoning_handler=forbidden_callback,
    )
    stream = Stream()
    asyncio.run(handler(stream))
    response = json.loads(stream.writes[-1][4:])
    assert response == {
        "type": "error",
        "code": "P2P_PROVIDER_COMPUTE_CONSENT_DISABLED",
    }


def test_one_shot_gpt_request_response_is_signed_and_replay_protected(monkeypatch):
    import json
    import sys
    from contextlib import nullcontext
    from types import SimpleNamespace
    from omega.libp2p_federation import (
        DOMAIN, _canonical, _hello, _sign_document, make_stream_handler,
    )

    remote_key = Ed25519PrivateKey.generate()
    local_key = Ed25519PrivateKey.generate()
    remote_peer = "remote-rust-peer"
    local_peer = "local-python-peer"
    request_id = "1" * 32
    hello = _hello(remote_key, remote_peer, ["llm.reasoning"], "a" * 64)
    hello.pop("signature")
    hello.update({
        "type": "reasoning.request",
        "request_id": request_id,
        "capability": "llm.reasoning",
        "prompt": "Explica la federación GPT",
        "model": "gpt-test",
    })
    signed_request = _sign_document(remote_key, hello)
    incoming = _canonical(signed_request)
    framed = len(incoming).to_bytes(4, "big") + incoming

    class Stream:
        def __init__(self):
            self.buffer = framed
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

    calls = []

    def reasoning_handler(request):
        calls.append(request)
        return {"content": "Respuesta GPT federada", "model": "gpt-test", "usage": {}}

    monkeypatch.setitem(
        sys.modules, "trio",
        SimpleNamespace(fail_after=lambda _seconds: nullcontext()),
    )
    handler = make_stream_handler(
        Host(), local_key, ["llm.reasoning"], consent=True,
        local_compute_opt_in=True, reasoning_handler=reasoning_handler,
    )

    def decode_response(stream):
        frame = stream.writes[-1]
        size = int.from_bytes(frame[:4], "big")
        return json.loads(frame[4:4 + size])

    first_stream = Stream()
    asyncio.run(handler(first_stream))
    first_response = decode_response(first_stream)
    signature = bytes.fromhex(first_response.pop("signature"))
    local_key.public_key().verify(
        signature, DOMAIN + _canonical(first_response),
    )
    assert first_response["type"] == "reasoning.response"
    assert first_response["request_id"] == request_id
    assert first_response["request_nonce"] == "a" * 64
    assert len(first_response["nonce"]) == 64
    assert first_response["result"] == "Respuesta GPT federada"
    assert calls[0]["remote_node_id"]

    replay_stream = Stream()
    asyncio.run(handler(replay_stream))
    replay_response = decode_response(replay_stream)
    replay_signature = bytes.fromhex(replay_response.pop("signature"))
    local_key.public_key().verify(
        replay_signature, DOMAIN + _canonical(replay_response),
    )
    assert replay_response["type"] == "reasoning.error"
    assert replay_response["code"] == "P2P_REQUEST_REPLAY"
    assert len(calls) == 1


def test_one_shot_gpt_request_requires_provider_compute_consent(monkeypatch):
    import json
    import sys
    from contextlib import nullcontext
    from types import SimpleNamespace
    from omega.libp2p_federation import (
        DOMAIN, _canonical, _hello, _sign_document, make_stream_handler,
    )

    remote_key = Ed25519PrivateKey.generate()
    local_key = Ed25519PrivateKey.generate()
    remote_peer = "remote-rust-peer"
    request = _hello(remote_key, remote_peer, ["llm.reasoning"], "b" * 64)
    request.pop("signature")
    request.update({
        "type": "reasoning.request",
        "request_id": "2" * 32,
        "capability": "llm.reasoning",
        "prompt": "No debe ejecutarse",
        "model": "gpt-test",
    })
    raw = _canonical(_sign_document(remote_key, request))
    framed = len(raw).to_bytes(4, "big") + raw

    class Stream:
        def __init__(self):
            self.buffer = framed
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
            return "local-python-peer"

    def forbidden_handler(_request):
        raise AssertionError("compute-disabled provider ran GPT inference")

    monkeypatch.setitem(
        sys.modules, "trio",
        SimpleNamespace(fail_after=lambda _seconds: nullcontext()),
    )
    handler = make_stream_handler(
        Host(), local_key, ["llm.reasoning"], consent=True,
        local_compute_opt_in=False, reasoning_handler=forbidden_handler,
    )
    stream = Stream()
    asyncio.run(handler(stream))
    frame = stream.writes[-1]
    size = int.from_bytes(frame[:4], "big")
    response = json.loads(frame[4:4 + size])
    signature = bytes.fromhex(response.pop("signature"))
    local_key.public_key().verify(signature, DOMAIN + _canonical(response))
    assert response["type"] == "reasoning.error"
    assert response["code"] == "P2P_PROVIDER_COMPUTE_CONSENT_DISABLED"
