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
    authority=QuorumFencingAuthority(members_by_epoch={7:{peer:public_key_b64(key) for peer,key in keys.items()}},revocation_epochs_by_epoch={7:4},fault_tolerance=1)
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


def _federated_claim(now, ledger_path, current=True, commit_boolean=False, tamper_certificate=False):
    from omega.federated_execution import sign_lease
    from omega.federated_runtime import FederatedTaskWorker
    from omega.federated_runtime import sign_consent
    from omega.federated_durable_fencing import SQLiteDurableFencingAuthority
    issuer=Ed25519PrivateKey.generate(); holder=Ed25519PrivateKey.generate()
    consent=sign_consent(subject_peer_id="holder",capabilities=["knowledge.search"],policy_digest="b"*64,
        issued_at_ms=now-10,expires_at_ms=now+60000,nonce="consent-1",revocation_epoch=9,private_key=holder)
    consent_digest=content_digest(canonical_json(consent["body"]))
    lease=sign_lease(task_id="task-x",lease_id="lease-x",issuer_peer_id="issuer",holder_peer_id="holder",
        fencing_token=8,capability="knowledge.search",policy_digest="b"*64,issued_at_ms=now-10,
        expires_at_ms=now+60000,private_key=issuer,consent_digest=consent_digest)
    members={f"authority-{i}":Ed25519PrivateKey.generate() for i in range(3)}
    quorum_body={"kind":"fencing-certificate","epoch":2,"taskId":"task-x","holderPeerId":"holder",
        "fencingToken":8,"revocationEpoch":9}
    votes=[]
    for peer,key in members.items():
        vote_body={"kind":"fencing-vote","epoch":2,"taskId":"task-x","holderPeerId":"holder",
            "fencingToken":8,"membershipPeerId":peer}
        votes.append({"peerId":peer,"publicKey":public_key_b64(key),
            "signedVote":{"body":vote_body,"publicKey":public_key_b64(key),
            "signature":base64.b64encode(key.sign(canonical_json(vote_body))).decode()}})
    replicas={f"replica-{i}":Ed25519PrivateKey.generate() for i in range(2)}
    class Backend:
        def __init__(self): self.claimed=False; self.commits=0; self.prepared=0; self.releases=0
        def claim_next(self,peer):
            if self.claimed: return None
            self.claimed=True
            return {"taskId":"task-x","signedLease":lease,"consent":consent,
                "holderPublicKey":public_key_b64(holder),"revocationEpoch":9,
                "quorumCertificate":{"body":quorum_body,"votes":votes},
                "capability":"knowledge.search","payload":{"q":"test"}}
        def claim(self,task_id,peer): return self.claim_next(peer)
        def renew(self,signed): return signed
        def is_current_lease(self,signed): return current
        def latest_checkpoint(self,task_id): return None
        def replicate_checkpoint(self,checkpoint,content):
            digest=checkpoint["body"]["stateDigest"]
            return [sign_retention_receipt(replica_peer_id=peer,task_id="task-x",
                checkpoint_digest=digest,fencing_token=8,retained_until_ms=now+50000,private_key=key)
                for peer,key in replicas.items()]
        def prepare_checkpoint_commit(self,signed,checkpoint,receipts):
            self.prepared += 1
            if commit_boolean:
                return True
            body = {
                "kind": "checkpoint-commit-certificate", "taskId": "task-x",
                "holderPeerId": "holder", "epoch": 2, "fencingToken": 8,
                "revocationEpoch": 9, "checkpointDigest": checkpoint["body"]["stateDigest"],
                "sequence": checkpoint["body"]["sequence"],
            }
            votes = []
            for peer, key in members.items():
                vote_body = dict(body, kind="checkpoint-commit-vote", membershipPeerId=peer)
                votes.append({
                    "peerId": peer, "publicKey": public_key_b64(key),
                    "signedVote": {
                        "body": vote_body, "publicKey": public_key_b64(key),
                        "signature": base64.b64encode(key.sign(canonical_json(vote_body))).decode(),
                    },
                })
            certificate = {"body": body, "votes": votes}
            if tamper_certificate:
                certificate["votes"][0]["signedVote"]["body"]["sequence"] += 1
            return certificate
        def commit_checkpoint(self,signed,checkpoint,receipts,certificate):
            self.commits += 1
            assert certificate["body"]["checkpointDigest"] == checkpoint["body"]["stateDigest"]
            return {"committed": True}
        def release(self,signed): self.releases+=1; return True
    class Executor:
        calls=0
        def capabilities(self): return {"knowledge.search"}
        def execute(self,capability,payload,checkpoint): self.calls+=1; return {"ok":True}
    backend=Backend(); executor=Executor()
    quorum=QuorumFencingAuthority(members_by_epoch={2:{peer:public_key_b64(key) for peer,key in members.items()}},revocation_epochs_by_epoch={2:9},fault_tolerance=1)
    durable_quorum=SQLiteDurableFencingAuthority(ledger_path,quorum=quorum)
    backend.durable_quorum = durable_quorum
    worker=FederatedTaskWorker(backend=backend,participant_peer_id="holder",issuer_public_key=public_key_b64(issuer),
        participant_private_key=holder,executor=executor,quorum=durable_quorum,
        trusted_replicas={peer:public_key_b64(key) for peer,key in replicas.items()},
        minimum_replicas=2,clock_ms=lambda:now)
    return worker,backend,executor

def test_federated_worker_handoff_claim_executes_once_and_commits_replicated_checkpoint(tmp_path):
    now=int(time.time()*1000); worker,backend,executor=_federated_claim(now,tmp_path/"fencing.sqlite3")
    assert worker.run_once() is True
    assert worker.run_once() is False
    assert executor.calls==1
    assert backend.prepared==1
    assert backend.commits==0
    stored = backend.durable_quorum.latest_checkpoint("task-x")
    assert stored is not None
    assert stored["body"]["sequence"] == 1
    assert backend.durable_quorum.checkpoint_content("task-x", 1) == b'{"result":{"ok":true},"taskId":"task-x"}'
    assert backend.releases==1

def test_federated_worker_rejects_stale_token_before_execution(tmp_path):
    now=int(time.time()*1000); worker,backend,executor=_federated_claim(now,tmp_path/"fencing.sqlite3",current=False)
    with pytest.raises(ContractError,match="STALE_FENCING_TOKEN"):
        worker.run_once()
    assert executor.calls==0
    assert backend.commits==0

def test_federated_worker_rejects_boolean_commit_ack(tmp_path):
    now=int(time.time()*1000)
    worker,backend,executor=_federated_claim(
        now,tmp_path/"fencing-boolean.sqlite3",commit_boolean=True
    )
    with pytest.raises(ContractError,match="BFT_COMMIT_CERTIFICATE_REQUIRED"):
        worker.run_once()
    assert executor.calls==1
    assert backend.prepared==1
    assert backend.commits==0


def test_federated_worker_never_persists_checkpoint_with_invalid_bft_certificate(tmp_path):
    now = int(time.time() * 1000)
    worker, backend, executor = _federated_claim(
        now, tmp_path / "fencing-invalid-certificate.sqlite3",
        tamper_certificate=True,
    )
    with pytest.raises(ContractError, match="BFT_COMMIT_QUORUM_NOT_REACHED"):
        worker.run_once()
    assert executor.calls == 1
    assert backend.durable_quorum.latest_checkpoint("task-x") is None
    with pytest.raises(KeyError, match="FEDERATED_CHECKPOINT_NOT_FOUND"):
        backend.durable_quorum.checkpoint_content("task-x", 1)
