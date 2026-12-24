from __future__ import annotations

import asyncio

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.libp2p_federation import fetch_shard_from_peer, store_shard_on_peer
from omega.sovereign_peer_cycle import (
    SovereignPeerLedger,
    create_consent_acceptance,
    create_consent_offer,
)


def _admitted_ledger(path, *, capabilities=None, expires_in=3600):
    local_key = Ed25519PrivateKey.generate()
    remote_key = Ed25519PrivateKey.generate()
    local_peer, remote_peer = "local-peer", "remote-peer"
    local_offer = create_consent_offer(
        local_key, sender_peer_id=local_peer, recipient_peer_id=remote_peer,
        capabilities=["federation.message"], lease_seconds=expires_in,
    )
    remote_acceptance = create_consent_acceptance(
        remote_key, local_offer, responder_peer_id=remote_peer,
    )
    remote_offer = create_consent_offer(
        remote_key, sender_peer_id=remote_peer, recipient_peer_id=local_peer,
        capabilities=capabilities or ["edge.shard.store", "edge.shard.fetch"],
        lease_seconds=expires_in,
    )
    local_acceptance = create_consent_acceptance(
        local_key, remote_offer, responder_peer_id=local_peer,
    )
    ledger = SovereignPeerLedger(path)
    ledger.admit(
        local_offer, remote_acceptance, local_peer_id=local_peer,
        remote_peer_id=remote_peer,
    )
    ledger.admit_remote_offer(
        remote_offer, local_acceptance, local_peer_id=local_peer,
        remote_peer_id=remote_peer,
    )
    return ledger, remote_peer


def test_bilateral_ledger_gates_store_and_fetch_capabilities(tmp_path):
    ledger, peer = _admitted_ledger(tmp_path / "ledger.sqlite3")
    assert ledger.require_admitted(peer, "edge.shard.store")["peer_id"] == peer
    assert ledger.require_admitted(peer, "edge.shard.fetch")["peer_id"] == peer
    with pytest.raises(ValueError, match="SOVEREIGN_PEER_IDENTITY_MISMATCH"):
        ledger.require_admitted(
            peer, "edge.shard.store", expected_public_key="00" * 32,
        )
    with pytest.raises(ValueError, match="SOVEREIGN_PEER_CAPABILITY_NOT_ADMITTED"):
        ledger.require_admitted(peer, "edge.shard.delete")


def test_bilateral_ledger_rejects_revoked_and_expired_shard_leases(tmp_path):
    ledger, peer = _admitted_ledger(tmp_path / "ledger.sqlite3", expires_in=60)
    assert ledger.revoke(peer) is True
    with pytest.raises(ValueError, match="SOVEREIGN_PEER_NOT_ADMITTED"):
        ledger.require_admitted(peer, "edge.shard.store")

    expired, expired_peer = _admitted_ledger(
        tmp_path / "expired.sqlite3", expires_in=60,
    )
    with pytest.raises(ValueError, match="SOVEREIGN_PEER_NOT_ADMITTED"):
        expired.require_admitted(expired_peer, "edge.shard.fetch", now=10**10)


def test_shard_stream_clients_fail_closed_without_sovereign_ledger():
    key = Ed25519PrivateKey.generate()
    async def store():
        return await store_shard_on_peer(
            None, "remote-peer", key, [], {}, 0, b"ciphertext",
            consent=True, admission_registry=object(),
        )
    async def fetch():
        return await fetch_shard_from_peer(
            None, "remote-peer", key, [], "a" * 64, 0, consent=True,
        )
    with pytest.raises(ValueError, match="SOVEREIGN_SHARD_LEDGER_REQUIRED"):
        asyncio.run(store())
    with pytest.raises(ValueError, match="SOVEREIGN_SHARD_LEDGER_REQUIRED"):
        asyncio.run(fetch())
