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


def test_local_capability_policy_rejects_unapproved_offer_scope():
    from omega.sovereign_peer_cycle import create_consent_offer

    key = Ed25519PrivateKey.generate()
    offer = create_consent_offer(
        key, sender_peer_id="remote-peer", recipient_peer_id="local-peer",
        capabilities=["edge.shard.store", "release.install"],
    )
    with pytest.raises(ValueError, match="SOVEREIGN_CAPABILITY_POLICY_REJECTED"):
        authorize_consent_offer(
            offer, expected_recipient_peer_id="local-peer",
            local_capabilities=["edge.shard.store"],
        )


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
