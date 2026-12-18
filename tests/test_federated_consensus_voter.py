import multiprocessing

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.federated_consensus_voter import DurableVoteLockError, SQLiteConsensusVoter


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
