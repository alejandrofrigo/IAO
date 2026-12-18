import base64
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from omega.federated_durable_fencing import DurableFencingError, SQLiteDurableFencingAuthority
from omega.federated_execution import canonical_json, public_key_b64
from omega.federated_runtime import QuorumFencingAuthority

def _fixture():
    keys = {f"peer-{i}": Ed25519PrivateKey.generate() for i in range(4)}
    members = {peer: public_key_b64(key) for peer, key in keys.items()}
    quorum = QuorumFencingAuthority(members_by_epoch={1: members},
        revocation_epochs_by_epoch={1: 4}, fault_tolerance=1)
    return keys, members, quorum

def _certificate(keys, members, *, task="task-a", holder="worker-a", token=1, revocation=4):
    body = {"kind":"fencing-certificate","taskId":task,"holderPeerId":holder,
            "epoch":1,"fencingToken":token,"revocationEpoch":revocation}
    votes = []
    for peer in ("peer-0","peer-1","peer-2"):
        vote_body = {"kind":"fencing-vote","taskId":task,"holderPeerId":holder,
            "epoch":1,"fencingToken":token,"revocationEpoch":revocation,"membershipPeerId":peer}
        votes.append({"peerId":peer,"publicKey":members[peer],"signedVote":{
            "body":vote_body,"publicKey":members[peer],
            "signature":base64.b64encode(keys[peer].sign(canonical_json(vote_body))).decode("ascii")}})
    return {"body":body,"votes":votes}

def test_durable_fencing_survives_restart_and_rejects_replayed_token(tmp_path):
    keys,members,quorum=_fixture()
    path=tmp_path/"fencing.sqlite3"
    authority=SQLiteDurableFencingAuthority(path,quorum=quorum)
    authority.verify_and_accept(_certificate(keys,members,token=7),task_id="task-a",expected_holder="worker-a")
    restarted_quorum=QuorumFencingAuthority(members_by_epoch={1:members},
        revocation_epochs_by_epoch={1:4},fault_tolerance=1)
    restarted=SQLiteDurableFencingAuthority(path,quorum=restarted_quorum)
    assert restarted.task_state("task-a")=={"membership_epoch":1,"fencing_token":7,"revocation_epoch":4}
    with pytest.raises(DurableFencingError,match="STALE_OR_REPLAYED"):
        restarted.verify_and_accept(_certificate(keys,members,token=7),task_id="task-a",expected_holder="worker-a")

def test_durable_fencing_rejects_bad_quorum_and_revocation_mismatch(tmp_path):
    keys,members,quorum=_fixture()
    authority=SQLiteDurableFencingAuthority(tmp_path/"fencing.sqlite3",quorum=quorum)
    bad=_certificate(keys,members,token=1); bad["votes"]=bad["votes"][:2]
    with pytest.raises(Exception,match="QUORUM"):
        authority.verify_and_accept(bad,task_id="task-a",expected_holder="worker-a")
    with pytest.raises(DurableFencingError,match="REVOCATION_MISMATCH"):
        authority.verify_and_accept(_certificate(keys,members,token=1),task_id="task-a",
            expected_holder="worker-a",expected_revocation_epoch=5)
    assert authority.state()=={"highest_epoch":0,"revocation_epoch":0}
