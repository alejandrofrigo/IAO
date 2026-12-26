"""Persistent local Ed25519 operator-control key, separate from peer identity."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.federation_identity import load_or_create_key

OPERATOR_CONTROL_KEY_FILENAME = "operator-control-ed25519.key"


def load_or_create_operator_control_key(state_dir: str | Path) -> Ed25519PrivateKey:
    """Load or create the operator-control key inside a protected peer state directory."""
    root = Path(state_dir)
    if root.is_symlink():
        raise RuntimeError("OPERATOR_CONTROL_STATE_DIR_SYMLINK_REFUSED")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if root.is_symlink() or not root.is_dir():
        raise RuntimeError("OPERATOR_CONTROL_STATE_DIR_INVALID")
    return load_or_create_key(root / OPERATOR_CONTROL_KEY_FILENAME)


def operator_control_identity(key: Any) -> dict[str, str]:
    """Return a public fingerprint; never return or serialize private key bytes."""
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("OPERATOR_CONTROL_PRIVATE_KEY_INVALID")
    public = key.public_key().public_bytes_raw()
    return {
        "operator_id": hashlib.sha256(public).hexdigest(),
        "public_key": public.hex(),
    }
