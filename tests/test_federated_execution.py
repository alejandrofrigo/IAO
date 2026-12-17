import hashlib
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.federated_execution import (
    ContractError,
    content_digest,
    public_key_b64,
    sign_checkpoint,
    sign_lease,
    verify_checkpoint,
    verify_lease,
)


def _lease(issuer, holder, *, now=None, token=1):
    now = int(time.time() * 1000) if now is None else now
    return sign_lease(
        task_id="task-1",
        lease_id="lease-1",
        issuer_peer_id="issuer-peer",
        holder_peer_id="holder-peer",
        fencing_token=token,
        capability="knowledge.search",
        policy_digest="a" * 64,
        issued_at_ms=now - 1000,
        expires_at_ms=now + 60_000,
        private_key=issuer,
    )


def test_signed_lease_is_bound_to_issuer_holder_and_capability():
    issuer = Ed25519PrivateKey.generate()
    envelope = _lease(issuer, "holder-peer")
    body = verify_lease(
        envelope,
        trusted_issuer_public_key=public_key_b64(issuer),
        expected_holder_peer_id="holder-peer",
        required_capability="knowledge.search",
    )
    assert body["fencingToken"] == 1
    with pytest.raises(ContractError, match="LEASE_HOLDER_MISMATCH"):
        verify_lease(
            envelope,
            trusted_issuer_public_key=public_key_b64(issuer),
            expected_holder_peer_id="other-peer",
        )
    with pytest.raises(ContractError, match="LEASE_CAPABILITY_MISMATCH"):
        verify_lease(
            envelope,
            trusted_issuer_public_key=public_key_b64(issuer),
            required_capability="replica.store",
        )


def test_lease_rejects_tampering_expiry_and_untrusted_issuer():
    issuer = Ed25519PrivateKey.generate()
    envelope = _lease(issuer, "holder-peer")
    tampered = {**envelope, "body": {**envelope["body"], "fencingToken": 99}}
    with pytest.raises(ContractError, match="INVALID_ED25519_SIGNATURE"):
        verify_lease(tampered, trusted_issuer_public_key=public_key_b64(issuer))
    with pytest.raises(ContractError, match="INVALID_ED25519_SIGNATURE"):
        verify_lease(
            envelope,
            trusted_issuer_public_key=public_key_b64(Ed25519PrivateKey.generate()),
        )
    with pytest.raises(ContractError, match="LEASE_EXPIRED_OR_INVALID"):
        verify_lease(
            envelope, trusted_issuer_public_key=public_key_b64(issuer),
            now_ms=envelope["body"]["expiresAt"] + 1,
        )


def test_checkpoint_is_bound_to_current_lease_and_content_hash():
    issuer = Ed25519PrivateKey.generate()
    holder = Ed25519PrivateKey.generate()
    now = int(time.time() * 1000)
    lease = verify_lease(
        _lease(issuer, "holder-peer", now=now),
        trusted_issuer_public_key=public_key_b64(issuer),
        expected_holder_peer_id="holder-peer",
        now_ms=now,
    )
    payload = b"durable checkpoint state"
    digest = content_digest(payload)
    checkpoint = sign_checkpoint(
        task_id=lease["taskId"],
        lease_id=lease["leaseId"],
        holder_peer_id=lease["holderPeerId"],
        fencing_token=lease["fencingToken"],
        sequence=1,
        state_cid="sha256:" + digest,
        state_digest=digest,
        created_at_ms=now,
        private_key=holder,
    )
    verified = verify_checkpoint(
        checkpoint, holder_public_key=public_key_b64(holder), lease=lease, now_ms=now
    )
    assert verified["stateDigest"] == hashlib.sha256(payload).hexdigest()
    stale_lease = {**lease, "fencingToken": lease["fencingToken"] + 1}
    with pytest.raises(ContractError, match="CHECKPOINT_LEASE_BINDING_MISMATCH"):
        verify_checkpoint(
            checkpoint, holder_public_key=public_key_b64(holder),
            lease=stale_lease, now_ms=now,
        )


def test_checkpoint_rejects_content_address_mismatch():
    issuer = Ed25519PrivateKey.generate()
    holder = Ed25519PrivateKey.generate()
    now = int(time.time() * 1000)
    lease = verify_lease(
        _lease(issuer, "holder-peer", now=now),
        trusted_issuer_public_key=public_key_b64(issuer),
        now_ms=now,
    )
    checkpoint = sign_checkpoint(
        task_id=lease["taskId"], lease_id=lease["leaseId"],
        holder_peer_id=lease["holderPeerId"], fencing_token=lease["fencingToken"],
        sequence=1, state_cid="sha256:" + "0" * 64, state_digest="1" * 64,
        created_at_ms=now, private_key=holder,
    )
    with pytest.raises(ContractError, match="CHECKPOINT_CONTENT_ADDRESS_MISMATCH"):
        verify_checkpoint(
            checkpoint, holder_public_key=public_key_b64(holder), lease=lease, now_ms=now
        )
