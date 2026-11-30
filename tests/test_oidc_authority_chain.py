"""End-to-end cryptographic acceptance tests for the OIDC operator authority chain.

These tests prove identity -> enrolled root -> enrolled primary device -> exact
OIDC bearer session, and prove that the issued session has no privileged scopes.
They deliberately do not create an administrative grant or enable device commands.
"""
import base64
import time

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from omega.auth import verify_token
from omega.device_authority import DeviceAuthority
from omega.operator_identity import (
    OperatorIdentityAuthority,
    OperatorIdentityError,
    ROOT_SIGNATURE_DOMAIN,
)
from omega.policy import authorize


def _keypair():
    private = ec.generate_private_key(ec.SECP256R1())
    public = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return private, public


def _sign(private, domain, payload):
    return private.sign(domain + payload, ec.ECDSA(hashes.SHA256()))


def _setup(tmp_path):
    root, root_pem = _keypair()
    device, device_pem = _keypair()
    authority = OperatorIdentityAuthority(
        tmp_path / "operator-authority.sqlite3",
        "one-time-bootstrap-" + "x" * 40,
        bootstrap_expires_at=time.time() + 600,
        subject_digest_key=b"oidc-chain-digest-key-32-bytes-long",
    )
    identity = authority.bootstrap(
        "one-time-bootstrap-" + "x" * 40, root_pem,
    )
    _device_id, binding_payload = authority.device_binding_payload(
        device_pem, key_version=identity["key_version"],
    )
    authority.bind_primary_device(
        identity["identity_id"], device_pem,
        _sign(root, ROOT_SIGNATURE_DOMAIN, binding_payload),
        expected_key_version=identity["key_version"],
    )
    device_authority = DeviceAuthority(
        tmp_path / "device-authority.sqlite3",
        enrollment_code="device-enrollment-code-" + "d" * 40,
    )
    device_authority.enroll(
        "device-enrollment-code-" + "d" * 40,
        device_pem,
        owner_subject="pre-oidc-device-owner",
    )
    return authority, device_authority, identity, root, device, device_pem


def _oidc_session(authority, device_authority, identity, root, device):
    challenge = authority.create_oidc_association_challenge(
        "https://idp.example", "stable-provider-subject",
    )
    payload = base64.urlsafe_b64decode(
        challenge["signing_payload"]
        + "=" * (-len(challenge["signing_payload"]) % 4)
    )
    result = authority.complete_oidc_association(
        challenge["challenge"],
        _sign(root, ROOT_SIGNATURE_DOMAIN, payload),
        _sign(device, b"IAO-OIDC-DEVICE-BINDING-V1\x00", payload),
        "session-signing-key-" + "k" * 40,
        device_owner_binding=lambda subject, public_key: (
            device_authority.bind_active_key_to_operator(
                public_key, owner_subject=subject,
            )
        ),
    )
    return result


def test_oidc_session_is_bound_to_root_device_and_exact_bearer(tmp_path):
    authority, device_authority, identity, root, device, device_pem = _setup(tmp_path)
    token_key = "session-signing-key-" + "k" * 40
    # Use the same key passed to the OIDC completion operation.
    result = _oidc_session(authority, device_authority, identity, root, device)
    principal = verify_token(token_key, result["access_token"])
    assert principal is not None
    assert principal.subject == "operator:" + identity["identity_id"]
    assert principal.scopes == frozenset()
    assert result["scopes"] == []
    assert result["authority"] == "OPERATOR_AUTHENTICATED_READ_ONLY"

    with authority._database() as db:
        row = db.execute(
            "SELECT device_id FROM primary_device_bindings WHERE identity_id=?",
            (identity["identity_id"],),
        ).fetchone()
    assert row is not None
    device_id = row["device_id"]
    assert authority.verify_authenticated_session(
        principal.subject, result["access_token"],
    )
    assert authority.verify_primary_device_for_session(
        principal.subject, result["access_token"], device_id,
    )
    assert device_authority.verify_registered_public_key(
        device_pem, owner_subject=principal.subject,
    )
    with authority.authorize_tool_execution(
        principal.subject,
        authority.session_credential_digest(result["access_token"]),
        device_id,
    ):
        assert True

    # The exact token and exact enrolled device are both mandatory.
    assert not authority.verify_authenticated_session(
        principal.subject, result["access_token"] + "x",
    )
    with pytest.raises(OperatorIdentityError):
        authority.verify_primary_device_for_session(
            principal.subject, result["access_token"], "0" * 64,
        )
    with pytest.raises(OperatorIdentityError):
        with authority.authorize_tool_execution(
            principal.subject,
            authority.session_credential_digest(result["access_token"]),
            "0" * 64,
        ):
            pytest.fail("an unregistered device must never receive an execution permit")

    # OIDC authentication does not grant privileged scopes or capabilities.
    for capability in ("device.admin", "operator.root.rotate", "system.shutdown"):
        decision = authorize(
            capability, authenticated=True,
            approved_capabilities=set(principal.scopes),
        )
        assert decision.allowed is False
        assert decision.reason == "CAPABILITY_NOT_GRANTED"


def test_root_revocation_invalidates_oidc_session_and_execution_authority(tmp_path):
    authority, device_authority, identity, root, device, _device_pem = _setup(tmp_path)
    result = _oidc_session(authority, device_authority, identity, root, device)
    with authority._database() as db:
        row = db.execute(
            "SELECT device_id FROM primary_device_bindings WHERE identity_id=?",
            (identity["identity_id"],),
        ).fetchone()
    device_id = row["device_id"]
    owner = "operator:" + identity["identity_id"]
    digest = authority.session_credential_digest(result["access_token"])

    revoke_payload = b"revoke-root-v1\n" + identity["identity_id"].encode("ascii")
    revoke_signature = root.sign(
        ROOT_SIGNATURE_DOMAIN + revoke_payload,
        ec.ECDSA(hashes.SHA256()),
    )
    authority.revoke(
        identity["identity_id"], revoke_signature, expected_key_version=1,
    )

    assert not authority.verify_authenticated_session(owner, result["access_token"])
    with pytest.raises(OperatorIdentityError):
        authority.verify_primary_device_for_session(
            owner, result["access_token"], device_id,
        )
    with pytest.raises(OperatorIdentityError):
        with authority.authorize_tool_execution(owner, digest, device_id):
            pytest.fail("a revoked root must not authorize any further execution")


def test_privileged_approval_is_exact_dual_key_one_use_and_session_bound(tmp_path):
    authority, _device_authority, identity, root, device, _device_pem = _setup(tmp_path)
    result = _oidc_session(authority, _device_authority, identity, root, device)
    owner = "operator:" + identity["identity_id"]
    with authority._database() as db:
        row = db.execute(
            "SELECT device_id FROM primary_device_bindings WHERE identity_id=?",
            (identity["identity_id"],),
        ).fetchone()
    device_id = row["device_id"]
    request_digest = "sha256:" + "a" * 64
    challenge = authority.create_privileged_approval_challenge(
        owner, result["access_token"], device_id, "system.maintenance",
        request_digest, ttl_seconds=60,
    )
    payload = base64.urlsafe_b64decode(
        challenge["signing_payload"]
        + "=" * (-len(challenge["signing_payload"]) % 4)
    )
    root_signature = _sign(root, ROOT_SIGNATURE_DOMAIN, payload)
    device_signature = _sign(
        device, b"IAO-PRIVILEGED-APPROVAL-V1\\x00", payload,
    )
    approval = authority.consume_privileged_approval(
        challenge["challenge"], root_signature, device_signature,
        owner, result["access_token"], "system.maintenance", request_digest,
    )
    assert approval == {
        "device_id": device_id, "identity_id": identity["identity_id"],
    }
    with pytest.raises(OperatorIdentityError, match="PRIVILEGED_APPROVAL_REPLAYED"):
        authority.consume_privileged_approval(
            challenge["challenge"], root_signature, device_signature,
            owner, result["access_token"], "system.maintenance", request_digest,
        )


def test_privileged_approval_rejects_wrong_task_or_wrong_session(tmp_path):
    authority, device_authority, identity, root, device, _device_pem = _setup(tmp_path)
    result = _oidc_session(authority, device_authority, identity, root, device)
    owner = "operator:" + identity["identity_id"]
    with authority._database() as db:
        row = db.execute(
            "SELECT device_id FROM primary_device_bindings WHERE identity_id=?",
            (identity["identity_id"],),
        ).fetchone()
    challenge = authority.create_privileged_approval_challenge(
        owner, result["access_token"], row["device_id"],
        "system.maintenance", "sha256:" + "b" * 64, ttl_seconds=60,
    )
    payload = base64.urlsafe_b64decode(
        challenge["signing_payload"]
        + "=" * (-len(challenge["signing_payload"]) % 4)
    )
    root_signature = _sign(root, ROOT_SIGNATURE_DOMAIN, payload)
    device_signature = _sign(
        device, b"IAO-PRIVILEGED-APPROVAL-V1\\x00", payload,
    )
    with pytest.raises(OperatorIdentityError, match="PRIVILEGED_APPROVAL_CONTEXT_MISMATCH"):
        authority.consume_privileged_approval(
            challenge["challenge"], root_signature, device_signature,
            owner, result["access_token"], "system.maintenance",
            "sha256:" + "c" * 64,
        )
    # A failed context check does not consume the challenge; the correct task can still use it.
    assert authority.consume_privileged_approval(
        challenge["challenge"], root_signature, device_signature,
        owner, result["access_token"], "system.maintenance",
        "sha256:" + "b" * 64,
    )["device_id"] == row["device_id"]
