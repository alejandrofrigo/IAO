import time, base64
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from omega.federated_execution import canonical_json, public_key_b64, content_digest
from omega.federated_runtime import ContractError, QuorumFencingAuthority, sign_consent, verify_consent, sign_retention_receipt, verify_retention_receipts

def test_consent_is_scoped_and_revocable():
    key=Ed25519PrivateKey.generate(); now=int(time.time()*1000)
    consent=sign_consent(subject_peer_id="peer-a",capabilities=["knowledge.search"],policy_digest="a"*64,issued_at_ms=now-1,expires_at_ms=now+10000,nonce="n-1",revocation_epoch=4,private_key=key)
    verify_consent(consent,subject_public_key=public_key_b64(key),expected_peer_id="peer-a",capability="knowledge.search",policy_digest="a"*64,current_revocation_epoch=4,now_ms=now)
    with pytest.raises(ContractError,match="CONSENT_REVOKED"):
        verify_consent(consent,subject_public_key=public_key_b64(key),expected_peer_id="peer-a",capability="knowledge.search",policy_digest="a"*64,current_revocation_epoch=5,now_ms=now)

def test_quorum_certificate_rejects_stale_fencing_token():
    keys={f"peer-{i}":Ed25519PrivateKey.generate() for i in range(3)}
    authority=QuorumFencingAuthority(members_by_epoch={7:{peer:public_key_b64(key) for peer,key in keys.items()}},fault_tolerance=1)
    def cert(token):
        body={"kind":"fencing-certificate","epoch":7,"taskId":"t-1","holderPeerId":"holder","fencingToken":token,"revocationEpoch":4}; votes=[]
        for peer,key in keys.items():
            vb={"kind":"fencing-vote","epoch":7,"taskId":"t-1","holderPeerId":"holder","fencingToken":token,"membershipPeerId":peer}
            votes.append({"peerId":peer,"publicKey":public_key_b64(key),"signedVote":{"body":vb,"publicKey":public_key_b64(key),"signature":base64.b64encode(key.sign(canonical_json(vb))).decode()}})
        return {"body":body,"votes":votes}
    authority.verify_and_accept(cert(12),task_id="t-1",expected_holder="holder",expected_revocation_epoch=4)
    with pytest.raises(ContractError,match="STALE_FENCING_TOKEN"): authority.verify_and_accept(cert(11),task_id="t-1",expected_holder="holder")

def test_retention_receipts_require_distinct_trusted_replicas():
    keys={f"replica-{i}":Ed25519PrivateKey.generate() for i in range(2)}; digest=content_digest(b"checkpoint"); now=int(time.time()*1000)
    receipts=[sign_retention_receipt(replica_peer_id=peer,task_id="t-1",checkpoint_digest=digest,fencing_token=3,retained_until_ms=now+50000,private_key=key) for peer,key in keys.items()]
    trusted={peer:public_key_b64(key) for peer,key in keys.items()}
    assert len(verify_retention_receipts(receipts,trusted_replicas=trusted,task_id="t-1",checkpoint_digest=digest,fencing_token=3,minimum_replicas=2,now_ms=now))==2
    with pytest.raises(ContractError,match="CHECKPOINT_RETENTION_QUORUM_NOT_REACHED"):
        verify_retention_receipts(receipts[:1],trusted_replicas=trusted,task_id="t-1",checkpoint_digest=digest,fencing_token=3,minimum_replicas=2,now_ms=now)


def test_task_worker_delegates_to_federated_runtime_without_local_store():
    from omega.task_worker import TaskWorker
    class Runtime:
        def run_once(self):
            return True
    worker=TaskWorker(None,None,federated_worker=Runtime())
    assert worker.run_once() is True
