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
