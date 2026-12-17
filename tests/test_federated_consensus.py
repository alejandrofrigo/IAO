import base64
import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.federated_consensus import (
    Membership,
    verify_commit_certificate,
    verify_proposal,
    verify_view_change_certificate,
)
from omega.federated_execution import ContractError, canonical_json, public_key_b64


def _signed(body, key):
    return {
        "body": body,
        "publicKey": public_key_b64(key),
        "signature": base64.b64encode(key.sign(canonical_json(body))).decode("ascii"),
    }


def _fixture():
    keys = {f"peer-{i}": Ed25519PrivateKey.generate() for i in range(4)}
    membership = Membership(
        epoch=9,
        validators={peer: public_key_b64(key) for peer, key in keys.items()},
        fault_tolerance=1,
    )
    return keys, membership


def _votes(keys, *, phase, height, view, digest, peers=None):
    peers = list(keys)[:3] if peers is None else peers
    return [
        _signed({
            "kind": "consensus-vote", "epoch": 9, "peerId": peer,
            "phase": phase, "height": height, "view": view,
            "proposalDigest": digest,
        }, keys[peer])
        for peer in peers
    ]


def test_membership_requires_exact_three_f_plus_one():
    keys, membership = _fixture()
    assert membership.quorum == 3
    with pytest.raises(ContractError, match="3F_PLUS_1"):
        Membership(epoch=9, validators={"a": public_key_b64(keys["peer-0"])}, fault_tolerance=1)


def test_commit_certificate_requires_three_distinct_precommit_votes():
    keys, membership = _fixture()
    digest = hashlib.sha256(b"block").hexdigest()
    cert = _votes(keys, phase="PRECOMMIT", height=3, view=2, digest=digest)
    verified = verify_commit_certificate(
        cert, membership=membership, height=3, view=2, proposal_digest=digest,
    )
    assert len(verified["committedBy"]) == 3
    with pytest.raises(ContractError, match="QUORUM_NOT_REACHED"):
        verify_commit_certificate(
            cert[:2], membership=membership, height=3, view=2, proposal_digest=digest,
        )


def test_view_change_requires_quorum_and_preserves_highest_lock():
    keys, membership = _fixture()
    locked_digest = hashlib.sha256(b"locked proposal").hexdigest()
    lock = {
        "view": 2,
        "proposalDigest": locked_digest,
        "votes": _votes(keys, phase="PREVOTE", height=5, view=2, digest=locked_digest),
    }
    changes = [
        _signed({
            "kind": "view-change", "epoch": 9, "peerId": peer,
            "height": 5, "targetView": 4, "highestLock": lock,
        }, keys[peer])
        for peer in list(keys)[:3]
    ]
    proof = verify_view_change_certificate(
        changes, membership=membership, height=5, target_view=4,
    )
    assert proof["safeProposalDigest"] == locked_digest
    assert proof["highestLockedView"] == 2


def test_new_view_proposal_must_extend_highest_verified_lock():
    keys, membership = _fixture()
    locked_digest = hashlib.sha256(b"locked").hexdigest()
    lock = {
        "view": 1,
        "proposalDigest": locked_digest,
        "votes": _votes(keys, phase="PREVOTE", height=7, view=1, digest=locked_digest),
    }
    changes = [
        _signed({
            "kind": "view-change", "epoch": 9, "peerId": peer,
            "height": 7, "targetView": 3, "highestLock": lock,
        }, keys[peer])
        for peer in list(keys)[:3]
    ]
    bad_body = {
        "kind": "proposal", "epoch": 9, "peerId": "peer-3",
        "height": 7, "view": 3,
        "proposalDigest": hashlib.sha256(b"conflicting").hexdigest(),
    }
    bad = _signed(bad_body, keys["peer-3"])
    with pytest.raises(ContractError, match="HIGHEST_LOCK"):
        verify_proposal(bad, membership=membership, view_change_certificate=changes)
    good = _signed({**bad_body, "proposalDigest": locked_digest}, keys["peer-3"])
    assert verify_proposal(
        good, membership=membership, view_change_certificate=changes,
    )["verifiedViewChange"]["safeProposalDigest"] == locked_digest


def test_duplicate_or_untrusted_voters_do_not_inflate_quorum():
    keys, membership = _fixture()
    digest = hashlib.sha256(b"block").hexdigest()
    one = _votes(keys, phase="PRECOMMIT", height=1, view=0, digest=digest, peers=["peer-0"])
    with pytest.raises(ContractError, match="QUORUM_NOT_REACHED"):
        verify_commit_certificate(
            one * 3, membership=membership, height=1, view=0, proposal_digest=digest,
        )


def test_boolean_epoch_and_view_counters_are_not_accepted_as_integers():
    keys, membership = _fixture()
    digest = hashlib.sha256(b"block").hexdigest()
    malformed_epoch = _signed({
        "kind": "consensus-vote", "epoch": True, "peerId": "peer-0",
        "phase": "PRECOMMIT", "height": 1, "view": 0,
        "proposalDigest": digest,
    }, keys["peer-0"])
    valid = _votes(keys, phase="PRECOMMIT", height=1, view=0, digest=digest, peers=["peer-1", "peer-2"])
    with pytest.raises(ContractError, match="QUORUM_NOT_REACHED"):
        verify_commit_certificate(
            [malformed_epoch, *valid], membership=membership,
            height=1, view=0, proposal_digest=digest,
        )
