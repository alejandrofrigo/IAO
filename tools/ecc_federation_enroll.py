"""Explicit local-side acceptance of a remote IAO/ECC federation peer.

Run once on EACH participating host. This command never modifies the remote
peer. It verifies a pinned HTTPS publication, proves possession of the remote
Ed25519 key with a fresh challenge, and persists the peer locally with only
the READ_ONLY capabilities selected by that local operator.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import stat
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from omega.ecc_federation_adapter import register_repository_catalog
from omega.federation import Node
from omega.federation_identity import load_or_create_key
from omega.federation_transport import (
    FederationTransportError,
    get_public_federation_json,
    post_public_federation_handshake,
)
from omega.store import Store
from omega.tools.knowledge_search import KnowledgeCorpus
from omega.tools.registry import ToolRegistry, ToolSpec


def _origin(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https" or not parsed.hostname
        or parsed.username or parsed.password
        or parsed.port not in (None, 443)
        or parsed.path not in ("", "/")
        or parsed.query or parsed.fragment
    ):
        raise ValueError("PUBLIC_HTTPS_ORIGIN_REQUIRED")
    return f"https://{parsed.netloc}"


def _publication(origin: str) -> dict:
    errors = []
    for path in ("/.well-known/iao-federation.json", "/fed/v1/publication"):
        try:
            status, value = get_public_federation_json(origin + path)
            if status == 200 and isinstance(value, dict):
                return value
            errors.append(f"{path}:HTTP_{status}")
        except (FederationTransportError, ValueError) as exc:
            errors.append(f"{path}:{getattr(exc, 'code', type(exc).__name__)}")
    raise RuntimeError("REMOTE_PUBLICATION_UNAVAILABLE:" + ",".join(errors))


def accept_peer(
    *, namespace: str, repository_root: Path, state_dir: Path,
    remote_origin: str, expected_node_id: str, grants: list[str],
) -> dict:
    if namespace not in {"ecc", "iao"}:
        raise ValueError("LOCAL_NAMESPACE_INVALID")
    origin = _origin(remote_origin)
    if (len(expected_node_id) != 16
            or any(ch not in "0123456789abcdef" for ch in expected_node_id)):
        raise ValueError("EXPECTED_NODE_ID_REQUIRED")
    if repository_root.is_symlink() or not repository_root.is_dir():
        raise ValueError("LOCAL_REPOSITORY_ROOT_INVALID")
    if state_dir.is_symlink() or not state_dir.is_dir():
        raise ValueError("LOCAL_STATE_DIRECTORY_MUST_EXIST")
    os.chmod(state_dir, 0o700)
    audit_key_env = os.environ.get("AUDIT_HMAC_KEY", "").encode("utf-8")
    audit_key_path = state_dir / "federation-enrollment-audit.key"
    if audit_key_env:
        if len(audit_key_env) < 32:
            raise ValueError("AUDIT_HMAC_KEY_TOO_SHORT")
        audit_key = audit_key_env
    else:
        if audit_key_path.is_symlink():
            raise ValueError("AUDIT_KEY_SYMLINK_REFUSED")
        if audit_key_path.exists():
            if not audit_key_path.is_file() or stat.S_IMODE(audit_key_path.stat().st_mode) & 0o077:
                raise ValueError("AUDIT_KEY_PERMISSIONS_INVALID")
            audit_key = audit_key_path.read_bytes()
            if len(audit_key) < 32:
                raise ValueError("AUDIT_KEY_INVALID")
        else:
            audit_key = secrets.token_bytes(32)
            fd = os.open(audit_key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.write(fd, audit_key)
                os.fsync(fd)
            finally:
                os.close(fd)

    key_path = state_dir / "federation-node-ed25519.key"
    if key_path.is_symlink() or not key_path.is_file():
        raise ValueError("LOCAL_FEDERATION_IDENTITY_NOT_INITIALIZED")
    key = load_or_create_key(key_path)
    registry = ToolRegistry()
    capabilities = register_repository_catalog(
        registry, repository_root, namespace=namespace,
        export_agents=[x.strip() for x in os.environ.get(
            "IAO_FEDERATION_EXPORT_AGENTS" if namespace == "iao" else "IAO_ECC_EXPORT_AGENTS", ""
        ).split(",") if x.strip()],
        export_skills=[x.strip() for x in os.environ.get(
            "IAO_FEDERATION_EXPORT_SKILLS" if namespace == "iao" else "IAO_ECC_EXPORT_SKILLS", ""
        ).split(",") if x.strip()],
        export_providers=[x.strip() for x in os.environ.get(
            "IAO_FEDERATION_EXPORT_PROVIDERS" if namespace == "iao" else "IAO_ECC_EXPORT_PROVIDERS", ""
        ).split(",") if x.strip()],
    )
    if namespace == "iao":
        corpus_dir = Path(os.environ.get("OMEGA_CORPUS_DIR", str(ROOT / "docs/corpus")))
        corpus = KnowledgeCorpus(corpus_dir)
        registry.register(ToolSpec(
            "knowledge.search", "1.0.0", "knowledge.search", "READ_ONLY", 2.0,
            KnowledgeCorpus.validate_input, corpus.run, corpus.verify,
        ))
        capabilities = (*capabilities, "knowledge.search")
    if any(cap not in capabilities for cap in grants):
        raise ValueError("GRANT_NOT_IN_LOCAL_READ_ONLY_ALLOWLIST")

    peer_store = state_dir / ("federation-peers.json" if namespace == "iao" else "peers.json")
    store = Store(state_dir / "federation-enrollment.db", audit_key=audit_key)
    try:
        node = Node(
            store, registry, key=key, served=frozenset(capabilities),
            peer_store_path=peer_store, audit_fn=store.audit,
        )
        publication = _publication(origin)
        if not Node.verify_publication(publication):
            raise ValueError("REMOTE_PUBLICATION_SIGNATURE_INVALID")
        if publication.get("consent") is not True:
            raise ValueError("REMOTE_OPERATOR_CONSENT_REQUIRED")
        remote_id = publication.get("node_id")
        if remote_id != expected_node_id:
            raise ValueError("REMOTE_NODE_ID_PIN_MISMATCH")
        if publication.get("endpoint") != origin + "/fed/v1/message":
            raise ValueError("REMOTE_ENDPOINT_ORIGIN_MISMATCH")
    
        nonce = secrets.token_hex(32)
        request_ts = node.clock()
        challenge = {
            "v": 1, "protocol": "iao-federation",
            "from": node.node_id, "to": remote_id,
            "nonce": nonce, "ts": request_ts,
        }
        status, proof = post_public_federation_handshake(
            origin + "/fed/v1/handshake", challenge,
        )
        if status != 200 or not isinstance(proof, dict):
            raise ValueError("REMOTE_CHALLENGE_FAILED")
        enrolled_id = node.enroll_verified_publication(
            publication, challenge, proof,
            granted_capabilities=grants,
        )
        return {
            "status": "LOCAL_ACCEPTANCE_PERSISTED",
            "local_namespace": namespace,
            "local_node_id": node.node_id,
            "remote_node_id": enrolled_id,
            "remote_origin": origin,
            "granted_inbound_capabilities": sorted(grants),
            "peer_store": str(peer_store),
            "restart_required": True,
            "remote_side_accepted": False,
            "next_step": "The remote operator must run the same command locally to accept this node.",
        }
    finally:
        store.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--namespace", choices=("ecc", "iao"), required=True)
    parser.add_argument("--repository-root", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--remote-origin", required=True)
    parser.add_argument("--expected-node-id", required=True)
    parser.add_argument("--grant", action="append", default=[],
                        help="Local READ_ONLY capability granted to the remote peer; repeat per capability.")
    args = parser.parse_args()
    try:
        result = accept_peer(
            namespace=args.namespace, repository_root=args.repository_root,
            state_dir=args.state_dir, remote_origin=args.remote_origin,
            expected_node_id=args.expected_node_id, grants=args.grant,
        )
    except Exception as exc:
        print(json.dumps({
            "status": "ACCEPTANCE_BLOCKED",
            "reason": getattr(exc, "code", str(exc))[:180],
        }, sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
