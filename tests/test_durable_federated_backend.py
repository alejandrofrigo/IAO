from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.durable_federated_backend import (
    DurableFencingError,
    DurableQuorumFencing,
    SQLiteFencingReplica,
)


def make_replicas(tmp_path):
    keys = {f"peer-{i}": Ed25519PrivateKey.generate() for i in range(4)}
    membership = {
        peer: key.public_key().public_bytes_raw().hex()
        for peer, key in keys.items()
    }
    replicas = [
        SQLiteFencingReplica(
            peer_id=peer, path=tmp_path / f"{peer}.sqlite",
            private_key=key, epoch=3, revocation_epoch=8,
            membership=membership,
        )
        for peer, key in keys.items()
    ]
    return replicas


def test_quorum_fencing_is_durable_across_replica_restarts(tmp_path):
    replicas = make_replicas(tmp_path)
    quorum = DurableQuorumFencing(
        replicas, fault_tolerance=1, epoch=3, revocation_epoch=8,
    )
    cert = quorum.certify(
        task_id="task-1", holder_peer_id="holder-a",
        fencing_token=10, lease_digest="a" * 64,
    )
    assert len(cert["votes"]) == 4
    assert quorum.is_current(
        task_id="task-1", holder_peer_id="holder-a",
        fencing_token=10, lease_digest="a" * 64,
    )

    restarted = make_replicas(tmp_path)
    quorum_after_restart = DurableQuorumFencing(
        restarted, fault_tolerance=1, epoch=3, revocation_epoch=8,
    )
    assert quorum_after_restart.is_current(
        task_id="task-1", holder_peer_id="holder-a",
        fencing_token=10, lease_digest="a" * 64,
    )
    with pytest.raises(DurableFencingError, match="STALE_FENCING_TOKEN"):
        restarted[0].accept({
            "kind": "fencing-proposal", "epoch": 3, "revocationEpoch": 8,
            "taskId": "task-1", "holderPeerId": "holder-a",
            "fencingToken": 9, "leaseDigest": "b" * 64,
        })


def test_same_token_cannot_be_reused_for_altered_lease_after_restart(tmp_path):
    replicas = make_replicas(tmp_path)
    quorum = DurableQuorumFencing(
        replicas, fault_tolerance=1, epoch=3, revocation_epoch=8,
    )
    quorum.certify(
        task_id="task-2", holder_peer_id="holder-a",
        fencing_token=4, lease_digest="c" * 64,
    )
    restarted = make_replicas(tmp_path)
    with pytest.raises(DurableFencingError, match="FENCING_TOKEN_EQUIVOCATION"):
        restarted[1].accept({
            "kind": "fencing-proposal", "epoch": 3, "revocationEpoch": 8,
            "taskId": "task-2", "holderPeerId": "holder-b",
            "fencingToken": 4, "leaseDigest": "d" * 64,
        })


def test_repeated_identical_proposal_is_idempotent_but_new_token_supersedes(tmp_path):
    replicas = make_replicas(tmp_path)
    quorum = DurableQuorumFencing(
        replicas, fault_tolerance=1, epoch=3, revocation_epoch=8,
    )
    first = quorum.certify(
        task_id="task-3", holder_peer_id="holder-a",
        fencing_token=1, lease_digest="e" * 64,
    )
    again = quorum.certify(
        task_id="task-3", holder_peer_id="holder-a",
        fencing_token=1, lease_digest="e" * 64,
    )
    assert first == again
    quorum.certify(
        task_id="task-3", holder_peer_id="holder-b",
        fencing_token=2, lease_digest="f" * 64,
    )
    assert not quorum.is_current(
        task_id="task-3", holder_peer_id="holder-a",
        fencing_token=1, lease_digest="e" * 64,
    )
    assert quorum.is_current(
        task_id="task-3", holder_peer_id="holder-b",
        fencing_token=2, lease_digest="f" * 64,
    )


def test_quorum_failure_is_fail_closed_and_revocation_epoch_is_pinned(tmp_path):
    replicas = make_replicas(tmp_path)
    quorum = DurableQuorumFencing(
        replicas[:2], fault_tolerance=1, epoch=3, revocation_epoch=8,
    )
    with pytest.raises(DurableFencingError, match="INSUFFICIENT_REPLICA_MEMBERSHIP"):
        quorum.certify(
            task_id="task-4", holder_peer_id="holder-a",
            fencing_token=1, lease_digest="1" * 64,
        )
    with pytest.raises(DurableFencingError, match="REPLICA_MEMBERSHIP_EPOCH_MISMATCH"):
        DurableQuorumFencing(
            [SQLiteFencingReplica(
                peer_id="peer-0", path=tmp_path / "revoked.sqlite",
                private_key=Ed25519PrivateKey.generate(), epoch=3,
                revocation_epoch=9, membership={
                    f"peer-{i}": key.public_key().public_bytes_raw().hex()
                    for i, key in enumerate(
                        [r.private_key for r in replicas]
                    )
                },
            )],
            fault_tolerance=0, epoch=3, revocation_epoch=8,
        )
