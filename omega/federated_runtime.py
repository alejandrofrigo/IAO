"""Federated runtime primitives and a Store-independent worker adapter."""
from __future__ import annotations
import base64, threading, time
from typing import Any, Protocol
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from omega.federated_execution import ContractError, canonical_json, content_digest, public_key_b64, verify_lease, verify_checkpoint, sign_checkpoint

def _verify_envelope(envelope, public_key, expected_kind):
    if not isinstance(envelope,dict) or set(envelope)!={"body","publicKey","signature"}: raise ContractError("INVALID_SIGNED_ENVELOPE")
    if envelope["publicKey"]!=public_key or not isinstance(envelope["body"],dict): raise ContractError("SIGNER_IDENTITY_MISMATCH")
    try: Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key,validate=True)).verify(base64.b64decode(envelope["signature"],validate=True),canonical_json(envelope["body"]))
    except (ValueError,TypeError,InvalidSignature) as exc: raise ContractError("INVALID_ED25519_SIGNATURE") from exc
    if envelope["body"].get("kind")!=expected_kind: raise ContractError("SIGNED_OBJECT_KIND_MISMATCH")
    return envelope["body"]

def sign_consent(*,subject_peer_id,capabilities,policy_digest,issued_at_ms,expires_at_ms,nonce,revocation_epoch,private_key):
    if not subject_peer_id or not capabilities or len(set(capabilities))!=len(capabilities): raise ContractError("CONSENT_FIELDS_INVALID")
    body={"protocol":"iaogpt-federated-execution-v1","kind":"consent","subjectPeerId":subject_peer_id,"capabilities":sorted(capabilities),"policyDigest":policy_digest,"issuedAt":issued_at_ms,"expiresAt":expires_at_ms,"nonce":nonce,"revocationEpoch":revocation_epoch}
    return {"body":body,"publicKey":public_key_b64(private_key),"signature":base64.b64encode(private_key.sign(canonical_json(body))).decode("ascii")}

def verify_consent(envelope,*,subject_public_key,expected_peer_id,capability,policy_digest,current_revocation_epoch,now_ms=None):
    body=_verify_envelope(envelope,subject_public_key,"consent"); now=int(time.time()*1000) if now_ms is None else now_ms
    if body.get("protocol")!="iaogpt-federated-execution-v1": raise ContractError("CONSENT_PROTOCOL_MISMATCH")
    if body.get("subjectPeerId")!=expected_peer_id: raise ContractError("CONSENT_SUBJECT_MISMATCH")
    if capability not in body.get("capabilities",[]): raise ContractError("CONSENT_CAPABILITY_MISMATCH")
    if body.get("policyDigest")!=policy_digest: raise ContractError("CONSENT_POLICY_MISMATCH")
    if body.get("revocationEpoch")!=current_revocation_epoch: raise ContractError("CONSENT_REVOKED")
    issued,expires=body.get("issuedAt"),body.get("expiresAt")
    if isinstance(issued,bool) or not isinstance(issued,int) or isinstance(expires,bool) or not isinstance(expires,int) or issued>now or expires<=now or expires<=issued: raise ContractError("CONSENT_EXPIRED_OR_INVALID")
    return body

class QuorumFencingAuthority:
    """Verify epoch-scoped 2f+1 certificates; consensus production is a backend duty."""
    def __init__(self,*,members_by_epoch,revocation_epochs_by_epoch,fault_tolerance):
        if fault_tolerance<0: raise ValueError("INVALID_FAULT_TOLERANCE")
        if not members_by_epoch or any(not isinstance(members,dict) for members in members_by_epoch.values()): raise ValueError("MEMBERSHIP_PUBLIC_KEYS_REQUIRED")
        if set(members_by_epoch)!=set(revocation_epochs_by_epoch): raise ValueError("REVOCATION_EPOCH_SNAPSHOT_REQUIRED")
        self.members_by_epoch=members_by_epoch; self.revocation_epochs_by_epoch=revocation_epochs_by_epoch
        self.current_epoch=max(members_by_epoch); self.threshold=2*fault_tolerance+1; self._highest={}; self._lock=threading.Lock()
    def verify_and_accept(self,certificate,*,task_id,expected_holder,expected_revocation_epoch=None,now_ms=None):
        body=certificate.get("body") if isinstance(certificate,dict) else None; votes=certificate.get("votes") if isinstance(certificate,dict) else None
        if not isinstance(body,dict) or not isinstance(votes,list): raise ContractError("QUORUM_CERTIFICATE_INVALID")
        epoch,token=body.get("epoch"),body.get("fencingToken")
        if body.get("kind")!="fencing-certificate" or body.get("taskId")!=task_id or body.get("holderPeerId")!=expected_holder or (expected_revocation_epoch is not None and body.get("revocationEpoch")!=expected_revocation_epoch) or isinstance(epoch,bool) or not isinstance(epoch,int) or epoch<1 or isinstance(token,bool) or not isinstance(token,int) or token<1: raise ContractError("QUORUM_CERTIFICATE_FIELDS_INVALID")
        if epoch!=self.current_epoch: raise ContractError("STALE_MEMBERSHIP_EPOCH")
        if body.get("revocationEpoch")!=self.revocation_epochs_by_epoch.get(epoch): raise ContractError("STALE_REVOCATION_EPOCH")
        members=self.members_by_epoch.get(epoch)
        if not members: raise ContractError("QUORUM_MEMBERSHIP_EPOCH_UNKNOWN")
        accepted=set()
        for vote in votes:
            if not isinstance(vote,dict): continue
            peer,key=vote.get("peerId"),vote.get("publicKey")
            if peer not in members or peer in accepted or not isinstance(key,str) or members[peer]!=key: continue
            try:
                vb=_verify_envelope(vote.get("signedVote"),key,"fencing-vote")
                if vb.get("epoch")==epoch and vb.get("taskId")==task_id and vb.get("holderPeerId")==expected_holder and vb.get("fencingToken")==token and vb.get("membershipPeerId")==peer: accepted.add(peer)
            except ContractError: pass
        if len(accepted)<self.threshold: raise ContractError("QUORUM_NOT_REACHED")
        with self._lock:
            old_epoch,old_token=self._highest.get(task_id,(0,0))
            if epoch<old_epoch or (epoch==old_epoch and token<=old_token): raise ContractError("STALE_FENCING_TOKEN")
            self._highest[task_id]=(epoch,token)
        return body

    def verify_commit_certificate(self, certificate, *, task_id, expected_holder,
                                   epoch, fencing_token, revocation_epoch,
                                   checkpoint_digest, sequence):
        body = certificate.get("body") if isinstance(certificate, dict) else None
        votes = certificate.get("votes") if isinstance(certificate, dict) else None
        expected = {
            "kind": "checkpoint-commit-certificate", "taskId": task_id,
            "holderPeerId": expected_holder, "epoch": epoch,
            "fencingToken": fencing_token, "revocationEpoch": revocation_epoch,
            "checkpointDigest": checkpoint_digest, "sequence": sequence,
        }
        if (not isinstance(body, dict) or not isinstance(votes, list)
                or body != expected or not isinstance(checkpoint_digest, str)
                or len(checkpoint_digest) != 64):
            raise ContractError("BFT_COMMIT_CERTIFICATE_BINDING_INVALID")
        try:
            int(checkpoint_digest, 16)
        except ValueError as exc:
            raise ContractError("BFT_COMMIT_CERTIFICATE_DIGEST_INVALID") from exc
        members = self.members_by_epoch.get(epoch)
        if not members or epoch != self.current_epoch:
            raise ContractError("BFT_COMMIT_MEMBERSHIP_EPOCH_INVALID")
        if self.revocation_epochs_by_epoch.get(epoch) != revocation_epoch:
            raise ContractError("BFT_COMMIT_REVOCATION_EPOCH_INVALID")
        accepted = set()
        for vote in votes:
            if not isinstance(vote, dict):
                continue
            peer, public = vote.get("peerId"), vote.get("publicKey")
            if peer not in members or peer in accepted or members[peer] != public:
                continue
            try:
                vote_body = _verify_envelope(vote.get("signedVote"), public, "checkpoint-commit-vote")
                if all(vote_body.get(k) == v for k, v in expected.items() if k != "kind") and vote_body.get("kind") == "checkpoint-commit-vote" and vote_body.get("membershipPeerId") == peer:
                    accepted.add(peer)
            except ContractError:
                continue
        if len(accepted) < self.threshold:
            raise ContractError("BFT_COMMIT_QUORUM_NOT_REACHED")
        return body

def sign_retention_receipt(*,replica_peer_id,task_id,checkpoint_digest,fencing_token,retained_until_ms,private_key):
    body={"kind":"checkpoint-retention","replicaPeerId":replica_peer_id,"taskId":task_id,"checkpointDigest":checkpoint_digest,"fencingToken":fencing_token,"retainedUntil":retained_until_ms}
    return {"body":body,"publicKey":public_key_b64(private_key),"signature":base64.b64encode(private_key.sign(canonical_json(body))).decode("ascii")}

def verify_retention_receipts(receipts,*,trusted_replicas,task_id,checkpoint_digest,fencing_token,minimum_replicas,now_ms=None):
    now=int(time.time()*1000) if now_ms is None else now_ms; accepted=set()
    for receipt in receipts:
        try:
            body=_verify_envelope(receipt,receipt.get("publicKey",""),"checkpoint-retention"); peer=body.get("replicaPeerId")
            if peer in trusted_replicas and trusted_replicas[peer]==receipt["publicKey"] and body.get("taskId")==task_id and body.get("checkpointDigest")==checkpoint_digest and body.get("fencingToken")==fencing_token and isinstance(body.get("retainedUntil"),int) and body["retainedUntil"]>now: accepted.add(peer)
        except (ContractError,KeyError,TypeError): pass
    if len(accepted)<minimum_replicas: raise ContractError("CHECKPOINT_RETENTION_QUORUM_NOT_REACHED")
    return accepted

class FederatedBackend(Protocol):
    def claim(self,task_id:str,participant_peer_id:str)->dict[str,Any]|None: ...
    def claim_next(self,participant_peer_id:str)->dict[str,Any]|None: ...
    def replicate_checkpoint(self,signed_checkpoint:dict[str,Any],content:bytes)->list[dict[str,Any]]: ...
    def is_current_lease(self,signed_lease:dict[str,Any])->bool: ...
    def renew(self,signed_lease:dict[str,Any])->dict[str,Any]|None: ...
    def prepare_checkpoint_commit(self,signed_lease:dict[str,Any],signed_checkpoint:dict[str,Any],receipts:list[dict[str,Any]])->dict[str,Any]: ...
    def commit_checkpoint(self,signed_lease:dict[str,Any],signed_checkpoint:dict[str,Any],receipts:list[dict[str,Any]],commit_certificate:dict[str,Any])->dict[str,Any]: ...
    def latest_checkpoint(self,task_id:str)->dict[str,Any]|None: ...
    def release(self,signed_lease:dict[str,Any])->bool: ...

class FederatedTaskWorker:
    """No Store/SQLite/supervisor dependency. Backend claim MUST be atomic and replicated."""
    def __init__(self,*,backend:FederatedBackend,participant_peer_id,issuer_public_key,participant_private_key,executor,quorum,trusted_replicas,minimum_replicas=2,clock_ms=None):
        self.backend,self.peer_id=backend,participant_peer_id; self.issuer_key,self.private_key=issuer_public_key,participant_private_key
        if getattr(quorum, "crash_durable", False) is not True:
            raise ContractError("CRASH_DURABLE_FENCING_AUTHORITY_REQUIRED")
        self.executor,self.quorum=executor,quorum; self.trusted_replicas,self.minimum_replicas=trusted_replicas,minimum_replicas
        self.clock_ms=clock_ms or (lambda:int(time.time()*1000)); self._active=set(); self._lock=threading.Lock()
    def run_once(self,task_id=None):
        claim=self.backend.claim_next(self.peer_id) if task_id is None else self.backend.claim(task_id,self.peer_id)
        if claim is None: return False
        task_id=claim["taskId"]; lease=claim["signedLease"]; body=lease["body"]; lease_id=body["leaseId"]
        with self._lock:
            if lease_id in self._active: raise ContractError("DUPLICATE_LOCAL_EXECUTION_REJECTED")
            self._active.add(lease_id)
        try:
            now=self.clock_ms()
            lb=verify_lease(lease,trusted_issuer_public_key=self.issuer_key,expected_holder_peer_id=self.peer_id,required_capability=claim["capability"],now_ms=now)
            verify_consent(claim["consent"],subject_public_key=claim["holderPublicKey"],expected_peer_id=self.peer_id,capability=claim["capability"],policy_digest=lb["policyDigest"],current_revocation_epoch=claim["revocationEpoch"],now_ms=now)
            if lb.get("consentDigest")!=content_digest(canonical_json(claim["consent"]["body"])): raise ContractError("LEASE_CONSENT_BINDING_MISMATCH")
            self.quorum.verify_and_accept(claim["quorumCertificate"],task_id=task_id,expected_holder=self.peer_id,expected_revocation_epoch=claim["revocationEpoch"])
            renewed=self.backend.renew(lease)
            if renewed is None: raise ContractError("FEDERATED_LEASE_RENEWAL_REJECTED")
            lease=renewed
            lb=verify_lease(lease,trusted_issuer_public_key=self.issuer_key,expected_holder_peer_id=self.peer_id,required_capability=claim["capability"],now_ms=self.clock_ms())
            if lb["fencingToken"]!=body["fencingToken"]: raise ContractError("LEASE_RENEWAL_CHANGED_FENCING_TOKEN")
            verify_consent(claim["consent"],subject_public_key=claim["holderPublicKey"],expected_peer_id=self.peer_id,capability=claim["capability"],policy_digest=lb["policyDigest"],current_revocation_epoch=claim["revocationEpoch"],now_ms=self.clock_ms())
            if not self.backend.is_current_lease(lease): raise ContractError("STALE_FENCING_TOKEN")
            if claim["capability"] not in self.executor.capabilities(): raise ContractError("PARTICIPANT_CAPABILITY_UNAVAILABLE")
            checkpoint_reader = getattr(self.quorum, "latest_checkpoint", None)
            checkpoint = checkpoint_reader(task_id) if callable(checkpoint_reader) else None
            if checkpoint is None:
                checkpoint = self.backend.latest_checkpoint(task_id)
            lease_state={"value":lease}; renew_stop=threading.Event(); renew_failed=threading.Event()
            renew_lock=threading.Lock()
            def renew_while_running():
                interval=max(0.1,min(5.0,(lb["expiresAt"]-self.clock_ms())/3000))
                while not renew_stop.wait(interval):
                    try:
                        with renew_lock: current=lease_state["value"]
                        renewed_lease=self.backend.renew(current)
                        if renewed_lease is None: raise ContractError("FEDERATED_LEASE_RENEWAL_REJECTED")
                        renewed_body=verify_lease(renewed_lease,trusted_issuer_public_key=self.issuer_key,expected_holder_peer_id=self.peer_id,required_capability=claim["capability"],now_ms=self.clock_ms())
                        if renewed_body["fencingToken"]!=body["fencingToken"]: raise ContractError("LEASE_RENEWAL_CHANGED_FENCING_TOKEN")
                        verify_consent(claim["consent"],subject_public_key=claim["holderPublicKey"],expected_peer_id=self.peer_id,capability=claim["capability"],policy_digest=renewed_body["policyDigest"],current_revocation_epoch=claim["revocationEpoch"],now_ms=self.clock_ms())
                        if not self.backend.is_current_lease(renewed_lease): raise ContractError("STALE_FENCING_TOKEN")
                        with renew_lock: lease_state["value"]=renewed_lease
                    except Exception:
                        renew_failed.set()
                        return
            renew_thread=threading.Thread(target=renew_while_running,name="iao-federated-lease-renewal",daemon=True)
            renew_thread.start()
            try:
                result=self.executor.execute(claim["capability"],claim["payload"],checkpoint)
            finally:
                renew_stop.set(); renew_thread.join(timeout=2.0)
            if renew_failed.is_set(): raise ContractError("FEDERATED_LEASE_LOST_DURING_EXECUTION")
            with renew_lock: lease=lease_state["value"]
            renewed=self.backend.renew(lease)
            if renewed is None: raise ContractError("FEDERATED_LEASE_RENEWAL_REJECTED")
            lease=renewed
            lb=verify_lease(lease,trusted_issuer_public_key=self.issuer_key,expected_holder_peer_id=self.peer_id,required_capability=claim["capability"],now_ms=self.clock_ms())
            if lb["fencingToken"]!=body["fencingToken"]: raise ContractError("LEASE_RENEWAL_CHANGED_FENCING_TOKEN")
            verify_consent(claim["consent"],subject_public_key=claim["holderPublicKey"],expected_peer_id=self.peer_id,capability=claim["capability"],policy_digest=lb["policyDigest"],current_revocation_epoch=claim["revocationEpoch"],now_ms=self.clock_ms())
            verify_lease(lease,trusted_issuer_public_key=self.issuer_key,expected_holder_peer_id=self.peer_id,required_capability=claim["capability"],now_ms=self.clock_ms())
            state=canonical_json({"taskId":task_id,"result":result}); digest=content_digest(state)
            cp=sign_checkpoint(task_id=task_id,lease_id=lb["leaseId"],holder_peer_id=self.peer_id,fencing_token=lb["fencingToken"],sequence=1 if checkpoint is None else checkpoint["body"]["sequence"]+1,state_cid="sha256:"+digest,state_digest=digest,created_at_ms=self.clock_ms(),private_key=self.private_key)
            verify_checkpoint(cp,holder_public_key=public_key_b64(self.private_key),lease=lb,now_ms=self.clock_ms())
            if not self.backend.is_current_lease(lease): raise ContractError("STALE_FENCING_TOKEN")
            receipts=self.backend.replicate_checkpoint(cp,state)
            verify_retention_receipts(receipts,trusted_replicas=self.trusted_replicas,task_id=task_id,checkpoint_digest=digest,fencing_token=lb["fencingToken"],minimum_replicas=self.minimum_replicas,now_ms=self.clock_ms())
            if not self.backend.is_current_lease(lease): raise ContractError("STALE_FENCING_TOKEN")
            # Obtain the quorum certificate before any durable checkpoint commit.
            # The backend's commit method must atomically persist checkpoint bytes,
            # this verified certificate, and the accepted fencing state.
            commit_certificate = self.backend.prepare_checkpoint_commit(lease, cp, receipts)
            if not isinstance(commit_certificate, dict):
                raise ContractError("BFT_COMMIT_CERTIFICATE_REQUIRED")
            atomic_commit = getattr(self.quorum, "commit_checkpoint_atomically", None)
            if not callable(atomic_commit):
                raise ContractError("ATOMIC_CHECKPOINT_STORE_REQUIRED")
            committed = atomic_commit(
                signed_lease=lease, signed_checkpoint=cp, content=state,
                receipts=receipts, commit_certificate=commit_certificate,
                epoch=claim["quorumCertificate"]["body"]["epoch"],
                revocation_epoch=claim["revocationEpoch"],
                issuer_public_key=self.issuer_key,
                holder_public_key=public_key_b64(self.private_key),
                now_ms=self.clock_ms(),
            )
            if not isinstance(committed, dict) or committed.get("committed") is not True:
                raise ContractError("FEDERATED_CHECKPOINT_ATOMIC_COMMIT_NOT_CONFIRMED")
            return True
        finally:
            self._active.discard(lease_id)
            if isinstance(lease,dict): self.backend.release(lease)
