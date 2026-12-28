from __future__ import annotations

import os
import stat

import pytest

from omega.xandita_runtime import (
    create_signed_status,
    load_or_create_signing_key,
    verify_signed_status,
    write_signed_status,
)


def test_xandita_signing_identity_survives_runtime_restarts(tmp_path):
    key_path = tmp_path / "state" / "xandita-ed25519.key"
    first = load_or_create_signing_key(key_path)
    second = load_or_create_signing_key(key_path)

    first_public = first.public_key().public_bytes_raw()
    second_public = second.public_key().public_bytes_raw()
    assert first_public == second_public
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(key_path.parent.stat().st_mode) == 0o700


def test_xandita_status_is_signed_and_does_not_claim_membership():
    key = load_or_create_signing_key  # keep the test independent of filesystem defaults
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    status = create_signed_status(
        signing_key,
        peer_id="12D3KooWExamplePersistentPeer",
        runtime_state="RUNNING",
        listen_addresses=[],
        updated_at=1_800_000_000,
    )
    assert verify_signed_status(status, now=1_800_000_000) is True
    assert status["membership_status"] == "NOT_ADMITTED"
    assert status["consent_status"] == "NOT_ESTABLISHED"
    assert status["granted_capabilities"] == []
    assert status["chatgpt_session_dependency"] is False

    tampered = dict(status)
    tampered["membership_status"] = "BASIC_MEMBER"
    assert verify_signed_status(tampered, now=1_800_000_000) is False


def test_xandita_status_is_persisted_atomically_without_private_key(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    status = create_signed_status(
        signing_key,
        peer_id="12D3KooWExamplePersistentPeer",
        runtime_state="RUNNING",
        listen_addresses=[],
        updated_at=1_800_000_000,
    )
    path = tmp_path / "private" / "runtime-status.json"
    write_signed_status(path, status)

    assert verify_signed_status(status, now=1_800_000_000) is True
    assert "private_key" not in path.read_text(encoding="utf-8")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
