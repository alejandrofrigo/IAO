import base64

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.federated_quorum_round import (
    QuorumRoundError,
    SQLiteFederationQuorumRound,
)


def _public_b64(key):
    return base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )).decode("ascii")


def _members():
    keys = {f"validator-{i}": Ed25519PrivateKey.generate() for i in range(4)}
    members = {peer: _public_b64(key) for peer, key in keys.items()}
    return keys, members


def _body():
    return {
        "protocol": "iaogpt-federation-transition-v1",
        "kind": "federation-transition",
        "transitionType": "epoch",
        "sequence": 1,
        "previousDigest": "a" * 64,
        "epoch": 2,
        "revocationEpoch": 0,
        "members": {},
        "revoked": [],
    }


def test_quorum_round_builds_certificate_from_three_distinct_durable_votes(tmp_path):
    keys, members = _members()
    body = _body()
    receiver = SQLiteFederationQuorumRound(
        tmp_path / "receiver.sqlite3", local_peer_id="validator-0",
        private_key=keys["validator-0"], members=members, epoch=2,
        fault_tolerance=1,
    )
    own_vote = receiver.sign_proposal(body)
    assert receiver.vote_count(body) == 1
    with pytest.raises(QuorumRoundError, match="QUORUM_NOT_REACHED"):
        receiver.certificate(body)

    for peer in ("validator-1", "validator-2"):
        remote = SQLiteFederationQuorumRound(
            tmp_path / f"{peer}.sqlite3", local_peer_id=peer,
            private_key=keys[peer], members=members, epoch=2,
            fault_tolerance=1,
        )
        receiver.receive_vote(body, remote.sign_proposal(body))

    certificate = receiver.certificate(body)
    assert len(certificate["votes"]) == 3
    assert {vote["peerId"] for vote in certificate["votes"]} == {
        "validator-0", "validator-1", "validator-2",
    }
    assert own_vote in certificate["votes"]


def test_quorum_round_persists_anti_equivocation_across_restart(tmp_path):
    keys, members = _members()
    path = tmp_path / "validator.sqlite3"
    first = SQLiteFederationQuorumRound(
        path, local_peer_id="validator-0", private_key=keys["validator-0"],
        members=members, epoch=2, fault_tolerance=1,
    )
    first.sign_proposal(_body())

    restarted = SQLiteFederationQuorumRound(
        path, local_peer_id="validator-0", private_key=keys["validator-0"],
        members=members, epoch=2, fault_tolerance=1,
    )
    conflicting = dict(_body(), previousDigest="b" * 64)
    with pytest.raises(QuorumRoundError, match="EQUIVOCATION_REJECTED"):
        restarted.sign_proposal(conflicting)
    assert restarted.vote_count(_body()) == 1


def test_quorum_round_rejects_untrusted_or_tampered_votes(tmp_path):
    keys, members = _members()
    receiver = SQLiteFederationQuorumRound(
        tmp_path / "receiver.sqlite3", local_peer_id="validator-0",
        private_key=keys["validator-0"], members=members, epoch=2,
        fault_tolerance=1,
    )
    remote = SQLiteFederationQuorumRound(
        tmp_path / "remote.sqlite3", local_peer_id="validator-1",
        private_key=keys["validator-1"], members=members, epoch=2,
        fault_tolerance=1,
    )
    vote = remote.sign_proposal(_body())
    tampered = dict(vote, signature=base64.b64encode(b"x" * 64).decode("ascii"))
    with pytest.raises(QuorumRoundError, match="SIGNATURE_INVALID"):
        receiver.receive_vote(_body(), tampered)
    unknown = dict(vote, peerId="unknown")
    with pytest.raises(QuorumRoundError, match="NOT_MEMBER"):
        receiver.receive_vote(_body(), unknown)


def test_quorum_certificate_applies_to_durable_transition_ledger(tmp_path):
    from omega.federated_transitions import SQLiteFederationTransitionLedger

    keys, members = _members()
    ledger = SQLiteFederationTransitionLedger(
        tmp_path / "transitions.sqlite3", initial_epoch=1,
        initial_revocation_epoch=0, initial_members=members,
        fault_tolerance=1,
    )
    body = {
        "protocol": "iaogpt-federation-transition-v1",
        "kind": "federation-transition",
        "transitionType": "epoch",
        "sequence": 1,
        "previousDigest": ledger.state()["digest"],
        "epoch": 2,
        "revocationEpoch": 0,
        "members": members,
        "revoked": [],
    }
    receiver = SQLiteFederationQuorumRound(
        tmp_path / "receiver.sqlite3", local_peer_id="validator-0",
        private_key=keys["validator-0"], members=members, epoch=2,
        fault_tolerance=1,
    )
    receiver.sign_proposal(body)
    for peer in ("validator-1", "validator-2"):
        remote = SQLiteFederationQuorumRound(
            tmp_path / f"{peer}.sqlite3", local_peer_id=peer,
            private_key=keys[peer], members=members, epoch=2,
            fault_tolerance=1,
        )
        receiver.receive_vote(body, remote.sign_proposal(body))

    applied = ledger.apply(receiver.certificate(body))
    assert applied["epoch"] == 2
    assert applied["sequence"] == 1
