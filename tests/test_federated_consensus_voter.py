import multiprocessing

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.federated_consensus_voter import DurableVoteLockError, SQLiteConsensusVoter
from omega.federated_execution import ContractError


def _cast(path, key_bytes, peer_id, holder, output):
    key = Ed25519PrivateKey.from_private_bytes(key_bytes)
    voter = SQLiteConsensusVoter(path, peer_id=peer_id, private_key=key)
    try:
        vote = voter.cast_vote(epoch=2, round_number=1, task_id="task-1",
                               holder_peer_id=holder, fencing_token=7, revocation_epoch=3)
        output.put(("ok", vote["body"]["holderPeerId"]))
    except DurableVoteLockError as exc:
        output.put(("rejected", str(exc)))


def test_vote_lock_survives_restart_and_refuses_conflicting_proposal(tmp_path):
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "voter.sqlite3"
    voter = SQLiteConsensusVoter(path, peer_id="peer-a", private_key=key)
    first = voter.cast_vote(epoch=2, round_number=1, task_id="task-1",
                            holder_peer_id="holder-a", fencing_token=7, revocation_epoch=3)
    restarted = SQLiteConsensusVoter(path, peer_id="peer-a", private_key=key)
    assert restarted.cast_vote(epoch=2, round_number=1, task_id="task-1",
                               holder_peer_id="holder-a", fencing_token=7, revocation_epoch=3) == first
    # A conflicting holder is rejected even in a later round/epoch; no
    # unsafe implicit unlock is permitted without a verified view-change proof.
    with pytest.raises(DurableVoteLockError, match="DOUBLE_VOTE"):
        restarted.cast_vote(epoch=3, round_number=2, task_id="task-1",
                            holder_peer_id="holder-b", fencing_token=8, revocation_epoch=3)
    same_lock_new_round = restarted.cast_vote(
        epoch=3, round_number=2, task_id="task-1",
        holder_peer_id="holder-a", fencing_token=7, revocation_epoch=3,
    )
    assert same_lock_new_round["body"]["round"] == 2
    assert restarted.verify_own_vote(first)


def test_voter_rejects_epoch_and_revocation_rollback(tmp_path):
    key = Ed25519PrivateKey.generate()
    voter = SQLiteConsensusVoter(tmp_path / "voter.sqlite3", peer_id="peer-a", private_key=key)
    voter.cast_vote(epoch=4, round_number=1, task_id="task-1",
                    holder_peer_id="holder", fencing_token=1, revocation_epoch=5)
    with pytest.raises(DurableVoteLockError, match="EPOCH_ROLLBACK"):
        voter.cast_vote(epoch=3, round_number=2, task_id="task-1",
                        holder_peer_id="holder", fencing_token=2, revocation_epoch=5)
    with pytest.raises(DurableVoteLockError, match="REVOCATION_ROLLBACK"):
        voter.cast_vote(epoch=4, round_number=2, task_id="task-1",
                        holder_peer_id="holder", fencing_token=2, revocation_epoch=4)


def test_independent_processes_cannot_double_vote_from_shared_voter_database(tmp_path):
    key = Ed25519PrivateKey.generate()
    key_bytes = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    path = str(tmp_path / "shared-voter.sqlite3")
    ctx = multiprocessing.get_context("spawn")
    output = ctx.Queue()
    processes = [
        ctx.Process(target=_cast, args=(path, key_bytes, "peer-a", holder, output))
        for holder in ("holder-a", "holder-b")
    ]
    for process in processes:
        process.start()
    for process in processes:
        process.join(20)
        assert process.exitcode == 0
    results = [output.get(timeout=3) for _ in processes]
    assert sum(result[0] == "ok" for result in results) == 1
    assert sum(result == ("rejected", "CONSENSUS_DOUBLE_VOTE_REFUSED") for result in results) == 1


def test_phase_vote_is_durable_scoped_and_rejects_equivocation(tmp_path):
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "phase-voter.sqlite3"
    voter = SQLiteConsensusVoter(path, peer_id="peer-a", private_key=key)
    digest = "a" * 64
    first = voter.cast_phase_vote(epoch=2, height=5, view=1, phase="PREVOTE",
                                  task_id="task-1", proposal_digest=digest,
                                  membership_peer_id="peer-a")
    restarted = SQLiteConsensusVoter(path, peer_id="peer-a", private_key=key)
    assert restarted.cast_phase_vote(epoch=2, height=5, view=1, phase="PREVOTE",
                                     task_id="task-1", proposal_digest=digest,
                                     membership_peer_id="peer-a") == first
    with pytest.raises(DurableVoteLockError, match="PHASE_LOCK_CONFLICT"):
        restarted.cast_phase_vote(epoch=2, height=5, view=2, phase="PREVOTE",
                                  task_id="task-1", proposal_digest="b" * 64,
                                  membership_peer_id="peer-a")
    second = restarted.cast_phase_vote(epoch=2, height=5, view=1, phase="PRECOMMIT",
                                       task_id="task-1", proposal_digest=digest,
                                       membership_peer_id="peer-a")
    assert second["body"]["phase"] == "PRECOMMIT"


def test_phase_vote_rejects_epoch_rollback_and_malformed_digest(tmp_path):
    key = Ed25519PrivateKey.generate()
    voter = SQLiteConsensusVoter(tmp_path / "phase-voter.sqlite3",
                                 peer_id="peer-a", private_key=key)
    voter.cast_phase_vote(epoch=3, height=1, view=0, phase="PREVOTE",
                          task_id="task-1", proposal_digest="c" * 64,
                          membership_peer_id="peer-a")
    with pytest.raises(DurableVoteLockError, match="EPOCH_ROLLBACK"):
        voter.cast_phase_vote(epoch=2, height=2, view=0, phase="PREVOTE",
                              task_id="task-1", proposal_digest="d" * 64,
                              membership_peer_id="peer-a")
    with pytest.raises(DurableVoteLockError, match="DIGEST_INVALID"):
        voter.cast_phase_vote(epoch=3, height=2, view=0, phase="PREVOTE",
                              task_id="task-1", proposal_digest="not-a-digest",
                              membership_peer_id="peer-a")


def test_certified_view_change_atomically_clears_unlocked_task_and_survives_restart(tmp_path):
    import base64
    from omega.federated_consensus import Membership
    from omega.federated_execution import ContractError, canonical_json, public_key_b64

    keys = {f"peer-{i}": Ed25519PrivateKey.generate() for i in range(4)}
    membership = Membership(
        epoch=1,
        validators={peer: public_key_b64(key) for peer, key in keys.items()},
        fault_tolerance=1,
    )
    voter = SQLiteConsensusVoter(
        tmp_path / "voter.sqlite3", peer_id="peer-0", private_key=keys["peer-0"],
    )
    voter.cast_phase_vote(
        epoch=1, height=9, view=0, phase="PREVOTE", task_id="task-x",
        proposal_digest="a" * 64, membership_peer_id="peer-0",
    )
    certificate = []
    for peer in ("peer-0", "peer-1", "peer-2"):
        body = {
            "kind": "view-change", "epoch": 1, "peerId": peer,
            "height": 9, "targetView": 1, "highestLock": None,
        }
        certificate.append({
            "body": body,
            "publicKey": public_key_b64(keys[peer]),
            "signature": base64.b64encode(keys[peer].sign(canonical_json(body))).decode("ascii"),
        })
    proof = voter.apply_view_change_certificate(
        membership=membership, height=9, target_view=1,
        certificate=certificate, task_id="task-x",
    )
    assert proof["safeProposalDigest"] is None
    restarted = SQLiteConsensusVoter(
        tmp_path / "voter.sqlite3", peer_id="peer-0", private_key=keys["peer-0"],
    )
    accepted = restarted.cast_phase_vote(
        epoch=1, height=9, view=1, phase="PREVOTE", task_id="task-x",
        proposal_digest="b" * 64, membership_peer_id="peer-0",
    )
    assert accepted["body"]["proposalDigest"] == "b" * 64
    assert restarted.apply_view_change_certificate(
        membership=membership, height=9, target_view=1,
        certificate=certificate, task_id="task-x",
    )["safeProposalDigest"] is None


def test_certified_view_change_rejects_insufficient_quorum_and_non_monotonic_view(tmp_path):
    import base64
    from omega.federated_consensus import Membership
    from omega.federated_execution import canonical_json, public_key_b64

    keys = {f"peer-{i}": Ed25519PrivateKey.generate() for i in range(4)}
    membership = Membership(
        epoch=1,
        validators={peer: public_key_b64(key) for peer, key in keys.items()},
        fault_tolerance=1,
    )
    voter = SQLiteConsensusVoter(
        tmp_path / "voter.sqlite3", peer_id="peer-0", private_key=keys["peer-0"],
    )
    def signed(peer, target):
        body = {
            "kind": "view-change", "epoch": 1, "peerId": peer,
            "height": 2, "targetView": target, "highestLock": None,
        }
        return {
            "body": body, "publicKey": public_key_b64(keys[peer]),
            "signature": base64.b64encode(keys[peer].sign(canonical_json(body))).decode("ascii"),
        }
    with pytest.raises(ContractError, match="VIEW_CHANGE_QUORUM"):
        voter.apply_view_change_certificate(
            membership=membership, height=2, target_view=1,
            certificate=[signed("peer-0", 1), signed("peer-1", 1)],
            task_id="task-y",
        )
    voter.apply_view_change_certificate(
        membership=membership, height=2, target_view=1,
        certificate=[signed("peer-0", 1), signed("peer-1", 1), signed("peer-2", 1)],
        task_id="task-y",
    )
    replay = voter.apply_view_change_certificate(
        membership=membership, height=2, target_view=1,
        certificate=[signed("peer-0", 1), signed("peer-1", 1), signed("peer-2", 1)],
        task_id="task-y",
    )
    assert replay["safeProposalDigest"] is None

    # Monotonicity must survive even when the certified transition clears
    # the proposal lock; otherwise an older view can be replayed as new state.
    voter.apply_view_change_certificate(
        membership=membership, height=2, target_view=2,
        certificate=[signed("peer-0", 2), signed("peer-1", 2), signed("peer-2", 2)],
        task_id="task-z",
    )
    with pytest.raises(DurableVoteLockError, match="NOT_MONOTONIC"):
        voter.apply_view_change_certificate(
            membership=membership, height=2, target_view=1,
            certificate=[signed("peer-0", 1), signed("peer-1", 1), signed("peer-2", 1)],
            task_id="task-z",
        )


def _cast_independent_phase_vote(path, key_bytes, peer_id, output):
    key = Ed25519PrivateKey.from_private_bytes(key_bytes)
    voter = SQLiteConsensusVoter(path, peer_id=peer_id, private_key=key)
    vote = voter.cast_phase_vote(
        epoch=1, height=11, view=0, phase="PREVOTE", task_id="task-independent",
        proposal_digest="e" * 64, membership_peer_id=peer_id,
    )
    output.put(vote)


def test_independent_processes_keys_and_databases_form_real_lock_certificate(tmp_path):
    import base64
    from omega.federated_consensus import Membership, verify_lock_certificate
    from omega.federated_execution import public_key_b64

    keys = {f"validator-{i}": Ed25519PrivateKey.generate() for i in range(4)}
    membership = Membership(
        epoch=1,
        validators={peer: public_key_b64(key) for peer, key in keys.items()},
        fault_tolerance=1,
    )
    ctx = multiprocessing.get_context("spawn")
    output = ctx.Queue()
    processes = []
    for peer in ("validator-0", "validator-1", "validator-2"):
        key_bytes = keys[peer].private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        db_path = str(tmp_path / f"{peer}.sqlite3")
        process = ctx.Process(
            target=_cast_independent_phase_vote,
            args=(db_path, key_bytes, peer, output),
        )
        processes.append(process)
    for process in processes:
        process.start()
    for process in processes:
        process.join(30)
        assert process.exitcode == 0
    votes = [output.get(timeout=5) for _ in processes]
    verified = verify_lock_certificate(
        {"view": 0, "proposalDigest": "e" * 64, "votes": votes},
        membership=membership, height=11,
    )
    assert len(verified["voters"]) == 3
    assert len({vote["body"]["peerId"] for vote in votes}) == 3
