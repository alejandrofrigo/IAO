import base64
import hashlib
import time

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from omega.operator_identity import (
    OperatorIdentityAuthority,
    OperatorIdentityError,
    ROOT_SIGNATURE_DOMAIN,
)


def make_keypair():
    private = ec.generate_private_key(ec.SECP256R1())
    public = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return private, public


def sign(private, domain, payload):
    return private.sign(domain + payload, ec.ECDSA(hashes.SHA256()))


def setup_authority(tmp_path):
    root, root_public = make_keypair()
    device, device_public = make_keypair()
    key = b"operator-subject-digest-key-32-bytes!!"
    authority = OperatorIdentityAuthority(
        tmp_path / "operator.sqlite3",
        "bootstrap-secret-" + "x" * 40,
        bootstrap_expires_at=time.time() + 600,
        subject_digest_key=key,
    )
    identity = authority.bootstrap(
        "bootstrap-secret-" + "x" * 40, root_public,
    )
    _device_id, payload = authority.device_binding_payload(
        device_public, key_version=1,
    )
    authority.bind_primary_device(
        identity["identity_id"], device_public,
        sign(root, ROOT_SIGNATURE_DOMAIN, payload),
        expected_key_version=1,
    )
    return authority, identity, root, device


def test_oidc_subject_binding_requires_both_root_and_primary_device(tmp_path):
    authority, _identity, root, device = setup_authority(tmp_path)
    challenge = authority.create_oidc_association_challenge(
        "https://issuer.example", "stable-subject-123",
    )
    payload = base64.urlsafe_b64decode(
        challenge["signing_payload"] + "=" * (-len(challenge["signing_payload"]) % 4)
    )
    root_signature = sign(root, ROOT_SIGNATURE_DOMAIN, payload)
    device_signature = sign(
        device, b"IAO-OIDC-DEVICE-BINDING-V1\x00", payload,
    )
    result = authority.complete_oidc_association(
        challenge["challenge"], root_signature, device_signature,
        "t" * 48,
    )
    assert result["authority"] == "OPERATOR_AUTHENTICATED_READ_ONLY"
    assert result["oidc_associated"] is True
    assert result["scopes"] == []
    assert authority.verify_authenticated_session(
        "operator:" + _identity["identity_id"], result["access_token"],
    )


def test_oidc_binding_rejects_wrong_device_and_is_one_time(tmp_path):
    authority, _identity, root, device = setup_authority(tmp_path)
    attacker, _attacker_public = make_keypair()
    challenge = authority.create_oidc_association_challenge(
        "https://issuer.example", "stable-subject-456",
    )
    payload = base64.urlsafe_b64decode(
        challenge["signing_payload"] + "=" * (-len(challenge["signing_payload"]) % 4)
    )
    root_signature = sign(root, ROOT_SIGNATURE_DOMAIN, payload)
    bad_device_signature = sign(
        attacker, b"IAO-OIDC-DEVICE-BINDING-V1\x00", payload,
    )
    with pytest.raises(OperatorIdentityError, match="INVALID_OIDC_BINDING_SIGNATURE"):
        authority.complete_oidc_association(
            challenge["challenge"], root_signature, bad_device_signature,
            "t" * 48,
        )
    device_signature = sign(device, b"IAO-OIDC-DEVICE-BINDING-V1\x00", payload)
    result = authority.complete_oidc_association(
        challenge["challenge"], root_signature, device_signature, "t" * 48,
    )
    assert result["oidc_associated"] is True
    with pytest.raises(OperatorIdentityError, match="OIDC_BINDING_REPLAYED"):
        authority.complete_oidc_association(
            challenge["challenge"], root_signature, device_signature, "t" * 48,
        )
