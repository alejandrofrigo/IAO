#!/usr/bin/env python3
"""Issue, import, or revoke node-scoped peer installation grants locally."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from omega.federation_identity import load_or_create_key
from omega.peer_install_authorization import (
    PeerInstallGrantStore,
    node_id,
    verify_install_grant,
)


def _trusted(state: Path) -> dict[str, bytes]:
    path = state / "federation" / "trusted-peer-keys.json"
    if path.is_symlink() or not path.is_file():
        raise SystemExit("LOCAL_TRUST_STORE_REQUIRED")
    document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("schema") != "IAOGPT_TRUSTED_PEERS_V1":
        raise SystemExit("LOCAL_TRUST_STORE_INVALID")
    result = {}
    for item in document.get("peers", []):
        if not isinstance(item, dict) or item.get("enabled") is not True:
            continue
        try:
            raw = bytes.fromhex(item["public_key"])
            peer_id = item["node_id"]
        except (KeyError, TypeError, ValueError):
            continue
        if len(raw) == 32 and node_id(raw) == peer_id:
            result[peer_id] = raw
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--state-dir", default=os.environ.get("IAO_STATE_DIR", "/var/lib/iao"))
    sub = parser.add_subparsers(dest="action", required=True)
    issue = sub.add_parser("issue")
    issue.add_argument("--peer-public-key", required=True)
    issue.add_argument("--lease-seconds", type=int, default=86400)
    issue.add_argument("--max-artifact-bytes", type=int, default=262144)
    issue.add_argument("--capabilities", nargs="+", default=[
        "release.install", "release.activate", "release.restart", "release.receipt.read",
    ])
    revoke = sub.add_parser("revoke")
    revoke.add_argument("--peer-node-id", required=True)
    import_grant = sub.add_parser("import")
    import_grant.add_argument("--grant-file", required=True)
    args = parser.parse_args()
    state = Path(args.state_dir).expanduser().resolve()
    key = load_or_create_key(state / "federation-node-ed25519.key")
    store = PeerInstallGrantStore(
        str(state / "federation" / "install-grants"), key,
    )
    if args.action == "issue":
        try:
            public = bytes.fromhex(args.peer_public_key)
        except ValueError as exc:
            raise SystemExit("PEER_PUBLIC_KEY_INVALID") from exc
        grant = store.issue(
            public, capabilities=args.capabilities,
            lease_seconds=args.lease_seconds,
            max_artifact_bytes=args.max_artifact_bytes,
        )
        print(json.dumps(grant, sort_keys=True))
        return 0
    if args.action == "revoke":
        store.revoke(args.peer_node_id)
        print(json.dumps({"status": "REVOKED", "peer_node_id": args.peer_node_id}))
        return 0
    raw_grant_path = Path(args.grant_file).expanduser()
    if raw_grant_path.is_symlink():
        raise SystemExit("GRANT_FILE_SYMLINK")
    grant_path = raw_grant_path.resolve(strict=True)
    grant = json.loads(grant_path.read_text(encoding="utf-8"))
    trusted = _trusted(state)
    issuer_id = grant.get("issuer_node_id")
    issuer_public = trusted.get(issuer_id)
    if issuer_public is None or grant.get("issuer_public_key") != issuer_public.hex():
        raise SystemExit("GRANT_ISSUER_NOT_PINNED")
    local_public = key.public_key().public_bytes_raw()
    verify_install_grant(
        grant, trusted_issuer_public_key=issuer_public,
        expected_grantee_public_key=local_public,
        required_capability="release.install",
    )
    if not {"release.activate", "release.restart", "release.receipt.read"}.issubset(set(grant["capabilities"])):
        raise SystemExit("GRANT_SCOPE_INCOMPLETE")
    destination_dir = state / "federation" / "remote-install-grants"
    destination_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    destination = destination_dir / (issuer_id + ".json")
    if destination.is_symlink():
        raise SystemExit("REMOTE_GRANT_PATH_SYMLINK")
    temporary = destination.with_suffix(".tmp")
    temporary.write_text(json.dumps(grant, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    os.chmod(temporary, 0o600)
    os.replace(temporary, destination)
    print(json.dumps({"status": "IMPORTED", "issuer_node_id": issuer_id}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
