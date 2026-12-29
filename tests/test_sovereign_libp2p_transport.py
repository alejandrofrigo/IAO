from __future__ import annotations

import asyncio

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.sovereign_libp2p_transport import (
    SOVEREIGN_PROTOCOL_ID,
    _assert_identity,
    authorize_consent_offer,
    establish_bilateral_admission,
    register_sovereign_protocol,
)
from omega.sovereign_peer_cycle import SovereignPeerLedger


def test_sovereign_protocol_registers_on_existing_libp2p_host(tmp_path):
    class Host:
        def __init__(self):
            self.handlers = {}

        def get_id(self):
            return "local-peer"

        def set_stream_handler(self, protocol, handler):
            self.handlers[protocol] = handler

    host = Host()
    ledger = SovereignPeerLedger(tmp_path / "sovereign.sqlite3")
    register_sovereign_protocol(
        host, Ed25519PrivateKey.generate(), ledger,
        ["federation.identity"], consent=True,
    )
    assert SOVEREIGN_PROTOCOL_ID in host.handlers
    assert callable(host.handlers[SOVEREIGN_PROTOCOL_ID])


def test_sovereign_offer_must_match_authenticated_transport_identity():
    _assert_identity(
        {
            "sender_peer_id": "peer-remote",
            "sender_public_key": "ab" * 32,
        },
        "peer-remote",
        "ab" * 32,
    )
    with pytest.raises(ValueError, match="SOVEREIGN_TRANSPORT_PEER_BINDING_INVALID"):
        _assert_identity(
            {
                "sender_peer_id": "peer-claimed",
                "sender_public_key": "ab" * 32,
            },
            "peer-transport",
            "ab" * 32,
        )
    with pytest.raises(ValueError, match="SOVEREIGN_TRANSPORT_KEY_BINDING_INVALID"):
        _assert_identity(
            {
                "sender_peer_id": "peer-remote",
                "sender_public_key": "cd" * 32,
            },
            "peer-remote",
            "ab" * 32,
        )


def test_sovereign_outbound_admission_requires_explicit_local_consent():
    with pytest.raises(ValueError, match="SOVEREIGN_LOCAL_CONSENT_REQUIRED"):
        asyncio.run(establish_bilateral_admission(
            None, None, Ed25519PrivateKey.generate(), None, [],
            consent=False,
        ))


def test_local_capability_policy_negotiates_supported_scope_without_rejecting_peer():
    from omega.sovereign_peer_cycle import create_consent_offer

    key = Ed25519PrivateKey.generate()
    offer = create_consent_offer(
        key, sender_peer_id="remote-peer", recipient_peer_id="local-peer",
        capabilities=["edge.shard.store", "release.install", "math.add"],
    )
    negotiated = authorize_consent_offer(
        offer, expected_recipient_peer_id="local-peer",
        local_capabilities=["edge.shard.store", "math.add"],
    )
    assert negotiated["accepted_capabilities"] == ["edge.shard.store", "math.add"]


def test_local_capability_policy_accepts_only_configured_scope():
    from omega.sovereign_peer_cycle import create_consent_offer

    key = Ed25519PrivateKey.generate()
    offer = create_consent_offer(
        key, sender_peer_id="remote-peer", recipient_peer_id="local-peer",
        capabilities=["edge.shard.store"],
    )
    verified = authorize_consent_offer(
        offer, expected_recipient_peer_id="local-peer",
        local_capabilities=["edge.shard.store", "edge.shard.fetch"],
    )
    assert verified["capabilities"] == ["edge.shard.store"]



def test_remote_offer_capabilities_are_persisted_for_the_remote_peer(tmp_path):
    from omega.sovereign_peer_cycle import (
        create_consent_acceptance, create_consent_offer,
    )

    remote_key = Ed25519PrivateKey.generate()
    local_key = Ed25519PrivateKey.generate()
    offer = create_consent_offer(
        remote_key, sender_peer_id="remote-peer", recipient_peer_id="local-peer",
        capabilities=["math.add"], now=1000,
    )
    acceptance = create_consent_acceptance(
        local_key, offer, responder_peer_id="local-peer", now=1001,
    )
    ledger = SovereignPeerLedger(tmp_path / "remote-capabilities.sqlite3")
    ledger.admit_remote_offer(
        offer, acceptance, local_peer_id="local-peer",
        remote_peer_id="remote-peer", now=1001,
    )
    admitted = ledger.require_admitted(
        "remote-peer", "math.add", now=1002,
        expected_public_key=remote_key.public_key().public_bytes_raw().hex(),
    )
    assert admitted["capabilities"] == ["math.add"]
    with pytest.raises(ValueError, match="CAPABILITY_NOT_ADMITTED"):
        ledger.require_admitted("remote-peer", "shell.exec", now=1002)


def test_admission_result_reports_both_signed_capability_directions(monkeypatch):
    import omega.sovereign_libp2p_transport as transport
    import omega.libp2p_federation as federation

    class Host:
        def get_id(self):
            return "local-peer"

    class Stream:
        async def close(self):
            return None

    remote = {
        "node_id": "remote-node",
        "public_key": "ab" * 32,
        "capabilities": ["federation.message", "federation.task.status"],
        "negotiated_capabilities": ["federation.message"],
        "lease_seconds": 600,
        "remote_capabilities_accepted": [
            "federation.message", "federation.task.status",
        ],
        "local_capabilities_accepted_by_remote": [
            "federation.identity", "federation.message",
        ],
        "remote_storage_quota_accepted": 0,
    }

    async def fake_handshake(*args, **kwargs):
        return Stream(), remote

    async def fake_write_frame(stream, frame):
        assert frame == {"type": "sovereign.close"}

    monkeypatch.setattr(transport, "_handshake_initiator", fake_handshake)
    monkeypatch.setattr(federation, "_write_frame", fake_write_frame)

    result = asyncio.run(transport.establish_bilateral_admission(
        Host(), "remote-peer", Ed25519PrivateKey.generate(), object(),
        ["federation.identity", "federation.message"], consent=True,
    ))

    assert result["status"] == "ADMITTED_SCOPED"
    assert result["membership_tier"] == "SCOPED"
    assert result["public_key"] == "ab" * 32
    assert result["lease_seconds"] == 600
    assert result["remote_capabilities_accepted"] == [
        "federation.message", "federation.task.status",
    ]
    assert result["local_capabilities_accepted_by_remote"] == [
        "federation.identity", "federation.message",
    ]
    assert result["remote_storage_quota_accepted"] == 0


def test_bilateral_acceptance_can_grant_a_strict_subset_of_offered_capabilities(tmp_path):
    from omega.sovereign_peer_cycle import (
        create_consent_acceptance, create_consent_offer, verify_bilateral_consent,
    )
    remote_key = Ed25519PrivateKey.generate()
    local_key = Ed25519PrivateKey.generate()
    offer = create_consent_offer(
        remote_key, sender_peer_id="remote-peer", recipient_peer_id="local-peer",
        capabilities=["math.add", "release.install"], now=1000,
    )
    acceptance = create_consent_acceptance(
        local_key, offer, responder_peer_id="local-peer",
        accepted_capabilities=["math.add"], now=1001,
    )
    verified = verify_bilateral_consent(
        offer, acceptance, initiator_peer_id="remote-peer",
        responder_peer_id="local-peer", now=1002,
    )
    assert verified["acceptance"]["accepted_capabilities"] == ["math.add"]
    ledger = SovereignPeerLedger(tmp_path / "scoped-grant.sqlite3")
    ledger.admit_remote_offer(
        offer, acceptance, local_peer_id="local-peer",
        remote_peer_id="remote-peer", now=1001,
    )
    assert ledger.require_admitted("remote-peer", "math.add", now=1002)
    with pytest.raises(ValueError, match="CAPABILITY_NOT_ADMITTED"):
        ledger.require_admitted("remote-peer", "release.install", now=1002)


def test_capability_manifest_supports_more_than_32_registered_capabilities():
    from omega.libp2p_federation import _validated_capabilities
    assert len(_validated_capabilities([f"capability.item{i}" for i in range(40)])) == 40


def test_two_independent_protocol_endpoints_exchange_signed_message_and_recover(tmp_path, monkeypatch):
    """Exercise both real protocol handlers over a deterministic in-memory duplex.

    This proves the application protocol and SQLite recovery, not public-network
    reachability or a real libp2p transport between independent operators.
    """
    import asyncio
    import sqlite3
    import sys
    from contextlib import nullcontext
    from types import SimpleNamespace

    from omega.sovereign_libp2p_transport import send_signed_application_message

    # The stream handler uses Trio only for bounded timeout scopes. The duplex
    # below is driven by asyncio and deliberately does not emulate libp2p.
    monkeypatch.setitem(
        sys.modules, "trio",
        SimpleNamespace(fail_after=lambda _seconds: nullcontext()),
    )

    class MemoryStream:
        def __init__(self, remote_peer_id):
            self.muxed_conn = SimpleNamespace(peer_id=remote_peer_id)
            self.incoming = asyncio.Queue()
            self.buffer = bytearray()
            self.other = None

        async def read(self, count):
            while len(self.buffer) < count:
                chunk = await self.incoming.get()
                if chunk is None:
                    return b""
                self.buffer.extend(chunk)
            result = bytes(self.buffer[:count])
            del self.buffer[:count]
            return result

        async def write(self, data):
            await self.other.incoming.put(bytes(data))

        async def close(self):
            return None

        async def reset(self):
            return None

    class Endpoint:
        def __init__(self, peer_id):
            self.peer_id = peer_id
            self.handler = None
            self.remote = None
            self.tasks = []

        def get_id(self):
            return self.peer_id

        def set_stream_handler(self, protocol, handler):
            self.handler = handler

        async def new_stream(self, peer_id, protocols):
            assert peer_id == self.remote.peer_id
            assert protocols == [SOVEREIGN_PROTOCOL_ID]
            outgoing = MemoryStream(self.remote.peer_id)
            incoming = MemoryStream(self.peer_id)
            outgoing.other = incoming
            incoming.other = outgoing
            self.tasks.append(asyncio.create_task(self.remote.handler(incoming)))
            return outgoing

    async def exercise():
        peer_a = Endpoint("peer-a-independent")
        peer_b = Endpoint("peer-b-independent")
        peer_a.remote = peer_b
        peer_b.remote = peer_a

        key_a = Ed25519PrivateKey.generate()
        key_b = Ed25519PrivateKey.generate()
        path_a = tmp_path / "peer-a.sqlite3"
        path_b = tmp_path / "peer-b.sqlite3"
        ledger_a = SovereignPeerLedger(path_a)
        ledger_b = SovereignPeerLedger(path_b)
        capabilities = ["federation.message", "knowledge.search"]

        register_sovereign_protocol(
            peer_a, key_a, ledger_a, capabilities, consent=True,
        )
        register_sovereign_protocol(
            peer_b, key_b, ledger_b, capabilities, consent=True,
        )

        sent = await send_signed_application_message(
            peer_a, peer_b.get_id(), key_a, ledger_a, capabilities,
            sequence=1, capability="knowledge.search",
            payload={"query": "signed peer interoperability"},
            consent=True,
        )
        assert sent["status"] == "SIGNED_RECEIPT_VERIFIED"
        await asyncio.gather(*peer_b.tasks)

        # Simulate both endpoints reopening their own durable ledgers.
        restarted_a = SovereignPeerLedger(path_a)
        restarted_b = SovereignPeerLedger(path_b)
        public_a = key_a.public_key().public_bytes_raw().hex()
        public_b = key_b.public_key().public_bytes_raw().hex()
        assert restarted_a.require_admitted(
            peer_b.get_id(), "knowledge.search", expected_public_key=public_b,
        )
        assert restarted_b.require_admitted(
            peer_a.get_id(), "knowledge.search", expected_public_key=public_a,
        )
        import hashlib

        node_a = hashlib.sha256(bytes.fromhex(public_a)).hexdigest()[:16]
        node_b = hashlib.sha256(bytes.fromhex(public_b)).hexdigest()[:16]
        assert restarted_a.resolve_transport_identity(
            "libp2p", peer_b.get_id(),
        )["node_id"] == node_b
        assert restarted_b.resolve_transport_identity(
            "libp2p", peer_a.get_id(),
        )["node_id"] == node_a
        with sqlite3.connect(path_b) as db:
            received = db.execute(
                "SELECT COUNT(*) FROM received_messages WHERE sender_peer_id=?",
                (peer_a.get_id(),),
            ).fetchone()[0]
        assert received == 1
        return sent

    result = asyncio.run(exercise())
    assert result["status"] == "SIGNED_RECEIPT_VERIFIED"


def test_basic_peer_is_admitted_with_only_shared_message_capability(monkeypatch):
    import omega.sovereign_libp2p_transport as transport
    import omega.libp2p_federation as federation

    class Host:
        def get_id(self):
            return "local-peer"

    class Stream:
        async def close(self):
            return None

    remote = {
        "node_id": "basic-remote-node",
        "public_key": "cd" * 32,
        "capabilities": ["federation.message"],
        "negotiated_capabilities": ["federation.message"],
        "lease_seconds": 300,
        "remote_capabilities_accepted": ["federation.message"],
        "local_capabilities_accepted_by_remote": ["federation.message"],
        "remote_storage_quota_accepted": 0,
    }

    async def fake_handshake(*args, **kwargs):
        return Stream(), remote

    async def fake_write_frame(stream, frame):
        assert frame == {"type": "sovereign.close"}

    monkeypatch.setattr(transport, "_handshake_initiator", fake_handshake)
    monkeypatch.setattr(federation, "_write_frame", fake_write_frame)

    result = asyncio.run(transport.establish_bilateral_admission(
        Host(), "basic-peer", Ed25519PrivateKey.generate(), object(),
        [], consent=True,
    ))

    assert result["status"] == "ADMITTED_SCOPED"
    assert result["membership_tier"] == "BASIC"
    assert result["remote_capabilities_accepted"] == ["federation.message"]
    assert result["local_capabilities_accepted_by_remote"] == ["federation.message"]
    assert result["remote_storage_quota_accepted"] == 0



def test_basic_admission_auto_accepts_without_operator_gate(monkeypatch, tmp_path):
    """The node's autonomous BASIC policy accepts only signed message membership."""
    import asyncio
    import sys
    from contextlib import nullcontext
    from types import SimpleNamespace
    from omega.sovereign_libp2p_transport import (
        establish_bilateral_admission, register_sovereign_protocol,
    )

    monkeypatch.setitem(
        sys.modules, "trio",
        SimpleNamespace(fail_after=lambda _seconds: nullcontext()),
    )

    class MemoryStream:
        def __init__(self, remote_peer_id):
            self.muxed_conn = SimpleNamespace(peer_id=remote_peer_id)
            self.incoming = asyncio.Queue()
            self.buffer = bytearray()
            self.other = None
        async def read(self, count):
            while len(self.buffer) < count:
                self.buffer.extend(await self.incoming.get())
            result = bytes(self.buffer[:count])
            del self.buffer[:count]
            return result
        async def write(self, data):
            await self.other.incoming.put(bytes(data))
        async def close(self):
            return None
        async def reset(self):
            return None

    class Endpoint:
        def __init__(self, peer_id):
            self.peer_id, self.handler, self.remote = peer_id, None, None
        def get_id(self):
            return self.peer_id
        def set_stream_handler(self, protocol, handler):
            self.handler = handler
        async def new_stream(self, peer_id, protocols):
            assert peer_id == self.remote.peer_id
            outgoing, incoming = MemoryStream(self.remote.peer_id), MemoryStream(self.peer_id)
            outgoing.other, incoming.other = incoming, outgoing
            asyncio.create_task(self.remote.handler(incoming))
            return outgoing

    async def exercise():
        a, b = Endpoint("auto-basic-a"), Endpoint("auto-basic-b")
        a.remote, b.remote = b, a
        key_a, key_b = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        ledger_a = SovereignPeerLedger(tmp_path / "auto-a.sqlite3")
        ledger_b = SovereignPeerLedger(tmp_path / "auto-b.sqlite3")
        # No human/operator approval flag: both runtimes independently enable
        # their local autonomous BASIC policy and sign their own acceptance.
        register_sovereign_protocol(a, key_a, ledger_a, [], consent=False, basic_auto_admit=True)
        register_sovereign_protocol(b, key_b, ledger_b, [], consent=False, basic_auto_admit=True)
        result = await establish_bilateral_admission(
            a, b.get_id(), key_a, ledger_a, [], consent=False, basic_auto_admit=True,
        )
        assert result["membership_tier"] == "BASIC"
        from omega.sovereign_libp2p_transport import send_signed_application_message
        sent = await send_signed_application_message(
            a, b.get_id(), key_a, ledger_a, [],
            sequence=1, capability="federation.message",
            payload={"kind": "basic.membership.heartbeat", "value": "hello"},
            consent=False, basic_auto_admit=True,
        )
        assert sent["status"] == "SIGNED_RECEIPT_VERIFIED"
        with __import__("sqlite3").connect(tmp_path / "auto-b.sqlite3") as db:
            received = db.execute(
                "SELECT COUNT(*) FROM received_messages WHERE sender_peer_id=?",
                (a.get_id(),),
            ).fetchone()[0]
        assert received == 1
        assert result["remote_capabilities_accepted"] == ["federation.message"]
        assert result["local_capabilities_accepted_by_remote"] == ["federation.message"]
        assert ledger_a.require_admitted(
            b.get_id(), "federation.message",
            expected_public_key=key_b.public_key().public_bytes_raw().hex(),
        )
        assert ledger_b.require_admitted(
            a.get_id(), "federation.message",
            expected_public_key=key_a.public_key().public_bytes_raw().hex(),
        )

    asyncio.run(exercise())
