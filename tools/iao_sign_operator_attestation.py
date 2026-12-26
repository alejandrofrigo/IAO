#!/usr/bin/env python3
"""Create one local dual-signed operator attestation after a real peer event.

This tool signs an operator's own observation only. It cannot verify that a
remote peer restarted or that the source was physically unavailable.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from omega.federation_identity import load_or_create_key  # noqa: E402
from omega.independent_source_loss_proof import (  # noqa: E402
    _libp2p_peer_id_from_ed25519_public_key,
    create_operator_attestation,
)
from omega.operator_control_identity import (  # noqa: E402
    OPERATOR_CONTROL_KEY_FILENAME,
    load_or_create_operator_control_key,
)


def _existing_private_key(path: Path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("REQUIRED_LOCAL_IDENTITY_KEY_MISSING_OR_UNSAFE")
    return load_or_create_key(path)


def _write_new_file(path: Path, content: bytes) -> None:
    if path.exists() or path.is_symlink():
        raise ValueError("OUTPUT_FILE_ALREADY_EXISTS_OR_UNSAFE")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--role", required=True, choices=("source", "replica"))
    parser.add_argument("--challenge-id", required=True)
    parser.add_argument("--challenge-nonce", required=True)
    parser.add_argument("--manifest-id", required=True)
    parser.add_argument("--shard-sha256", required=True)
    parser.add_argument("--expected-plaintext-sha256", required=True)
    parser.add_argument("--recovered-plaintext-sha256")
    parser.add_argument("--observed-at", type=int, default=None)
    parser.add_argument("--confirm-observation", action="store_true", required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)

    try:
        state_dir = args.state_dir.expanduser()
        if state_dir.is_symlink() or not state_dir.is_dir():
            raise ValueError("PEER_STATE_DIRECTORY_MISSING_OR_UNSAFE")
        peer_key_path = state_dir / "federation-node-ed25519.key"
        operator_key_path = state_dir / OPERATOR_CONTROL_KEY_FILENAME
        peer_key = _existing_private_key(peer_key_path)
        if operator_key_path.is_symlink() or not operator_key_path.is_file():
            raise ValueError("OPERATOR_CONTROL_KEY_NOT_INITIALIZED")
        operator_key = load_or_create_operator_control_key(state_dir)
        peer_public = peer_key.public_key().public_bytes_raw()
        peer_id = _libp2p_peer_id_from_ed25519_public_key(peer_public)
        observed_at = int(time.time()) if args.observed_at is None else args.observed_at
        binding = {
            "challenge_id": args.challenge_id,
            "challenge_nonce": args.challenge_nonce,
            "manifest_id": args.manifest_id,
            "shard_sha256": args.shard_sha256,
            "expected_plaintext_sha256": args.expected_plaintext_sha256,
        }
        attestation = create_operator_attestation(
            args.role,
            peer_key=peer_key,
            operator_key=operator_key,
            peer_id=peer_id,
            binding=binding,
            observed_at=observed_at,
            recovered_plaintext_sha256=args.recovered_plaintext_sha256,
        )
        encoded = (json.dumps(attestation, sort_keys=True, separators=(",", ":")) + "\n").encode()
        if args.output is None:
            sys.stdout.buffer.write(encoded)
        else:
            _write_new_file(args.output.expanduser(), encoded)
            print(json.dumps({
                "result": "ATTESTATION_CREATED",
                "role": args.role,
                "peer_id": peer_id,
                "output": str(args.output),
                "private_keys_exported": False,
                "physical_event_independently_verified": False,
            }, sort_keys=True))
        return 0
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        print(json.dumps({
            "result": "BLOCKED",
            "reason": str(exc) or type(exc).__name__,
        }, sort_keys=True))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
