from __future__ import annotations

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.peer_install_authorization import (
    InstallAuthorizationRejected,
    issue_install_grant,
    verify_install_grant,
)


def _public(key):
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )


def test_install_grant_is_bound_to_one_peer_and_one_capability():
    issuer = Ed25519PrivateKey.generate()
    grantee = Ed25519PrivateKey.generate()
    grant = issue_install_grant(
        issuer, _public(grantee),
        capabilities=["release.install", "release.activate"],
        now=1_000_000,
    )
    result = verify_install_grant(
        grant,
        trusted_issuer_public_key=_public(issuer),
        expected_grantee_public_key=_public(grantee),
        required_capability="release.install",
        now=1_000_001,
    )
    assert result["status"] == "AUTHORIZED"
    assert result["grantee_node_id"]


def test_install_grant_rejects_different_peer_and_revoked_grant():
    issuer = Ed25519PrivateKey.generate()
    grantee = Ed25519PrivateKey.generate()
    stranger = Ed25519PrivateKey.generate()
    grant = issue_install_grant(
        issuer, _public(grantee), capabilities=["release.install"], now=1_000_000,
    )
    with pytest.raises(InstallAuthorizationRejected):
        verify_install_grant(
            grant, trusted_issuer_public_key=_public(issuer),
            expected_grantee_public_key=_public(stranger),
            required_capability="release.install", now=1_000_001,
        )
    with pytest.raises(InstallAuthorizationRejected):
        verify_install_grant(
            grant, trusted_issuer_public_key=_public(issuer),
            expected_grantee_public_key=_public(grantee),
            required_capability="release.install",
            revoked_nonces={grant["nonce"]}, now=1_000_001,
        )


def test_install_grant_rejects_expiry_tampering_and_excessive_lease():
    issuer = Ed25519PrivateKey.generate()
    grantee = Ed25519PrivateKey.generate()
    grant = issue_install_grant(
        issuer, _public(grantee), capabilities=["release.install"],
        lease_seconds=300, now=1_000_000,
    )
    with pytest.raises(InstallAuthorizationRejected):
        verify_install_grant(
            grant, trusted_issuer_public_key=_public(issuer),
            expected_grantee_public_key=_public(grantee),
            required_capability="release.install", now=1_000_301,
        )
    grant["max_artifact_bytes"] = 1
    with pytest.raises(InstallAuthorizationRejected):
        verify_install_grant(
            grant, trusted_issuer_public_key=_public(issuer),
            expected_grantee_public_key=_public(grantee),
            required_capability="release.install", now=1_000_001,
        )


def test_install_grant_fails_closed_on_unknown_or_ungranted_capability():
    issuer = Ed25519PrivateKey.generate()
    grantee = Ed25519PrivateKey.generate()
    grant = issue_install_grant(
        issuer, _public(grantee), capabilities=["release.receipt.read"],
        now=1_000_000,
    )
    with pytest.raises(InstallAuthorizationRejected):
        verify_install_grant(
            grant, trusted_issuer_public_key=_public(issuer),
            expected_grantee_public_key=_public(grantee),
            required_capability="release.install", now=1_000_001,
        )
