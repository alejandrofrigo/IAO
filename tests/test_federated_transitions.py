import base64

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.federated_execution import canonical_json, public_key_b64
from omega.federated_transitions import SQLiteFederationTransitionLedger, TransitionError


def _fixture(tmp_path):
    keys = {f"v{i}": Ed25519PrivateKey.generate() for i in range(4)}
    members = {peer: public_key_b64(key) for peer, key in keys.items()}
    ledger = SQLiteFederationTransitionLedger(
        tmp_path / "federation.sqlite3", initial_epoch=1,
        initial_revocation_epoch=2, initial_members=members, fault_tolerance=1,
    )
    return keys, members, ledger


def _cert(keys, members, state, *, kind="epoch", epoch=None, revocation=None,
          new_members=None, revoked=None, signers=("v0", "v1", "v2")):
    body = {
        "protocol": "iaogpt-federation-transition-v1",
        "kind": "federation-transition",
        "transitionType": kind,
        "sequence": state["sequence"] + 1,
        "previousDigest": state["digest"],
        "epoch": state["epoch"] + (1 if kind in {"epoch", "membership"} else 0) if epoch is None else epoch,
        "revocationEpoch": state["revocationEpoch"] + (1 if kind == "revocation" else 0) if revocation is None else revocation,
        "members": state["members"] if new_members is None else new_members,
        "revoked": state["revoked"] if revoked is None else revoked,
    }
    votes = []
    for peer in signers:
        votes.append({
            "peerId": peer, "publicKey": members[peer],
            "signature": base64.b64encode(keys[peer].sign(canonical_json(body))).decode("ascii"),
        })
    return {"body": body, "votes": votes}


def test_certified_epoch_transition_is_durable_and_replay_is_rejected(tmp_path):
    keys, members, ledger = _fixture(tmp_path)
    cert = _cert(keys, members, ledger.state())
    expected = ledger.apply(cert)
    restarted = SQLiteFederationTransitionLedger(
        tmp_path / "federation.sqlite3", initial_epoch=1,
        initial_revocation_epoch=2, initial_members=members, fault_tolerance=1,
    )
    assert restarted.state() == expected
    with pytest.raises(TransitionError, match="SEQUENCE_OR_PARENT"):
        restarted.apply(cert)


def test_membership_removal_tombstones_identity_and_prevents_reuse(tmp_path):
    keys, members, ledger = _fixture(tmp_path)
    replacement = Ed25519PrivateKey.generate()
    reduced = {k: v for k, v in members.items() if k != "v3"}
    reduced["v4"] = public_key_b64(replacement)
    cert = _cert(keys, members, ledger.state(), kind="membership",
                 new_members=reduced, revoked=["v3"])
    state = ledger.apply(cert)
    reused = dict(reduced, v3=members["v3"])
    bad = _cert(keys, members, state, kind="membership",
                epoch=state["epoch"] + 1, new_members=reused, revoked=["v3"])
    with pytest.raises(TransitionError, match="REVOKED_IDENTITY_REUSE"):
        ledger.apply(bad)


def test_revocation_transition_requires_new_epoch_and_quorum(tmp_path):
    keys, members, ledger = _fixture(tmp_path)
    replacement = Ed25519PrivateKey.generate()
    reduced = {k: v for k, v in members.items() if k != "v3"}
    reduced["v4"] = public_key_b64(replacement)
    cert = _cert(keys, members, ledger.state(), kind="revocation",
                 new_members=reduced, revoked=["v3"])
    applied = ledger.apply(cert)
    assert applied["revocationEpoch"] == 3
    assert "v3" not in applied["members"]
    state = ledger.state()
    bad = _cert(keys, members, state, kind="epoch", signers=("v0", "v1"))
    with pytest.raises(TransitionError, match="QUORUM"):
        ledger.apply(bad)


def test_transition_rejects_epoch_rollback_and_parent_conflict(tmp_path):
    keys, members, ledger = _fixture(tmp_path)
    bad = _cert(keys, members, ledger.state(), epoch=1)
    with pytest.raises(TransitionError, match="CONTRADICTION"):
        ledger.apply(bad)
    assert ledger.state()["sequence"] == 0
