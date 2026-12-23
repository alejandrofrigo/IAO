import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.libp2p_federation import (
    DOMAIN,
    _canonical,
    _node_identity,
    _verify_transition_gossip_document,
)


def _document(key, certificate):
    node_id, public_key = _node_identity(key)
    body = {
        "type": "federation.transition.gossip",
        "sender_node_id": node_id,
        "sender_public_key": public_key,
        "issued_at": time.time(),
        "nonce": "a" * 64,
        "certificate": certificate,
    }
    return dict(body, signature=key.sign(DOMAIN + _canonical(body)).hex()), {
        "node_id": node_id, "public_key": public_key,
    }


def test_transition_gossip_binds_signature_to_authenticated_peer():
    key = Ed25519PrivateKey.generate()
    document, remote = _document(key, {"body": {"sequence": 1}, "votes": []})
    assert _verify_transition_gossip_document(document, remote)["certificate"] == document["certificate"]


def test_transition_gossip_rejects_tampering_and_identity_substitution():
    key = Ed25519PrivateKey.generate()
    document, remote = _document(key, {"body": {"sequence": 1}, "votes": []})
    altered = dict(document, certificate={"body": {"sequence": 2}, "votes": []})
    with pytest.raises(ValueError, match="BINDING_INVALID|SIGNATURE_INVALID"):
        _verify_transition_gossip_document(altered, remote)
    other = dict(remote, node_id="different-peer")
    with pytest.raises(ValueError, match="BINDING_INVALID"):
        _verify_transition_gossip_document(document, other)
