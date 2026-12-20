from __future__ import annotations

import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.libp2p_federation import (
    DISCOVERY_EVIDENCE_DOMAIN,
    _canonical,
    _verify_discovery_evidence_gossip,
)


def _signed_batch(key, peer_id, address):
    public = key.public_key().public_bytes_raw()
    node_id = __import__("hashlib").sha256(public).hexdigest()[:16]
    body = {
        "type": "federation.discovery.evidence",
        "sender_node_id": node_id,
        "sender_public_key": public.hex(),
        "issued_at": time.time(),
        "nonce": "a" * 64,
        "records": [{"peer_id": peer_id, "multiaddrs": [address]}],
    }
    return dict(body, signature=key.sign(DISCOVERY_EVIDENCE_DOMAIN + _canonical(body)).hex()), {
        "node_id": node_id, "public_key": public.hex(),
    }


def test_discovery_gossip_requires_authenticated_sender_and_valid_signature():
    key = Ed25519PrivateKey.generate()
    peer = "12D3KooWPeerIdentity000000000000000000000"
    document, remote = _signed_batch(key, peer, "/ip4/8.8.8.8/tcp/4001/p2p/" + peer)
    records = _verify_discovery_evidence_gossip(document, remote)
    assert len(records) == 1
    assert records[0]["peer_id"] == peer
    assert records[0]["source"] == "gossip:" + remote["node_id"]


def test_discovery_gossip_rejects_tampering_and_wrong_transport_identity():
    key = Ed25519PrivateKey.generate()
    peer = "12D3KooWPeerIdentity000000000000000000000"
    document, remote = _signed_batch(key, peer, "/ip4/8.8.8.8/tcp/4001/p2p/" + peer)
    document["records"][0]["multiaddrs"] = ["/ip4/1.1.1.1/tcp/4001/p2p/" + peer]
    with pytest.raises(ValueError, match="SIGNATURE_INVALID"):
        _verify_discovery_evidence_gossip(document, remote)
    original, _ = _signed_batch(key, peer, "/ip4/8.8.8.8/tcp/4001/p2p/" + peer)
    with pytest.raises(ValueError, match="BINDING_INVALID"):
        _verify_discovery_evidence_gossip(original, {"node_id": "0" * 16, "public_key": remote["public_key"]})
