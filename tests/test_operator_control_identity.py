from __future__ import annotations

import stat

import pytest

from omega.federation_identity import load_or_create_key
from omega.operator_control_identity import (
    OPERATOR_CONTROL_KEY_FILENAME,
    load_or_create_operator_control_key,
    operator_control_identity,
)


def test_operator_control_key_is_persistent_and_separate_from_peer_key(tmp_path):
    peer_key = load_or_create_key(tmp_path / "federation-node-ed25519.key")
    first = load_or_create_operator_control_key(tmp_path)
    second = load_or_create_operator_control_key(tmp_path)
    assert first.private_bytes_raw() == second.private_bytes_raw()
    assert first.private_bytes_raw() != peer_key.private_bytes_raw()
    identity = operator_control_identity(first)
    assert len(identity["operator_id"]) == 64
    assert len(identity["public_key"]) == 64
    assert identity["operator_id"] != identity["public_key"]


def test_operator_control_key_file_has_restricted_permissions(tmp_path):
    key = load_or_create_operator_control_key(tmp_path)
    assert key
    path = tmp_path / OPERATOR_CONTROL_KEY_FILENAME
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_operator_control_key_refuses_symlink_state_directory(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "linked-state"
    link.symlink_to(target, target_is_directory=True)
    with pytest.raises(RuntimeError, match="OPERATOR_CONTROL_STATE_DIR_SYMLINK_REFUSED"):
        load_or_create_operator_control_key(link)


def test_operator_control_identity_rejects_non_ed25519_key():
    with pytest.raises(ValueError, match="OPERATOR_CONTROL_PRIVATE_KEY_INVALID"):
        operator_control_identity(object())
