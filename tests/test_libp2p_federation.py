from __future__ import annotations

import asyncio
import json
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
