#!/usr/bin/env python3
"""Create and publish the signed IAOGPT network-genesis announcement.

This tool publishes metadata only. It never starts a node, enrolls devices,
or grants network membership. Keep the Ed25519 root key offline and distribute
its public key through an authenticated installer/update channel.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

GENESIS_DOMAIN = b"IAOGPT-GENESIS-MANIFEST-V1\0"
NETWORK_DOMAIN = b"IAO-MESH-NETWORK-v1\0"
DESCRIPTOR = {"crypto": "ed25519", "network": "opaque-peer-mesh", "protocol": 1}
PROTOCOL = "/iaogpt/kad/1.0.0"
MAX_MANIFEST_TTL = 30 * 24 * 60 * 60
MAX_MANIFEST_BYTES = 64 * 1024


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def network_id() -> str:
    return hashlib.sha256(NETWORK_DOMAIN + canonical_json(DESCRIPTOR)).hexdigest()


def load_root(path: Path) -> Ed25519PrivateKey:
    raw = path.read_bytes()
    if len(raw) != 32:
        raise ValueError("GENESIS_ROOT_KEY_MUST_BE_32_RAW_BYTES")
    return Ed25519PrivateKey.from_private_bytes(raw)


def public_key_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()


def create_manifest(key: Ed25519PrivateKey, sources: list[str], ttl: int) -> dict[str, Any]:
    now = int(time.time())
    if not 60 <= ttl <= MAX_MANIFEST_TTL:
        raise ValueError("GENESIS_TTL_OUT_OF_RANGE")
    if not 1 <= len(sources) <= 16 or len(set(sources)) != len(sources):
        raise ValueError("GENESIS_SOURCES_MUST_BE_1_TO_16_UNIQUE_URIS")
    body: dict[str, Any] = {
        "schema": "iaogpt-network-genesis",
        "version": 1,
        "network_id": network_id(),
        "protocol": PROTOCOL,
        "created_at": now,
        "expires_at": now + ttl,
        "discovery_sources": sources,
        "root_public_key": public_key_hex(key),
    }
    body["signature"] = key.sign(GENESIS_DOMAIN + canonical_json(body)).hex()
    return body


def ipfs_add(api: str, manifest: bytes, timeout: float = 15.0) -> str:
    boundary = "----IAOGPT" + secrets.token_hex(12)
    payload = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="file"; filename="iaogpt-genesis.json"\r\n'
        "Content-Type: application/json\r\n\r\n"
    ).encode() + manifest + f"\r\n--{boundary}--\r\n".encode()
    endpoint = api.rstrip("/") + "/api/v0/add?pin=true&cid-version=1"
    request = urllib.request.Request(
        endpoint, data=payload, method="POST",
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        if response.status != 200:
            raise RuntimeError(f"IPFS_ADD_HTTP_{response.status}")
        lines = [line for line in response.read(256 * 1024).splitlines() if line.strip()]
    if not lines:
        raise RuntimeError("IPFS_ADD_EMPTY_RESPONSE")
    result = json.loads(lines[-1])
    cid = result.get("Hash")
    if not isinstance(cid, str) or not 10 <= len(cid) <= 128:
        raise RuntimeError("IPFS_ADD_CID_INVALID")
    return cid


def nostr_event(cid: str, manifest_hash: str, root: Ed25519PrivateKey, announcer_secret_hex: str) -> dict[str, Any]:
    try:
        from coincurve import PrivateKey
    except ImportError as exc:
        raise RuntimeError("Install the genesis optional dependencies (coincurve, websockets)") from exc
    # The Nostr announcement identity is separately provisioned; it cannot
    # authorize IAOGPT membership and must not reuse the Ed25519 root key.
    if len(announcer_secret_hex) != 64:
        raise ValueError("IAOGPT_NOSTR_ANNOUNCER_SECRET_HEX_REQUIRED")
    signing_key = PrivateKey(bytes.fromhex(announcer_secret_hex))
    created = int(time.time())
    content = json.dumps({
        "schema": "iaogpt-genesis-announcement",
        "version": 1,
        "network_id": network_id(),
        "manifest_cid": cid,
        "manifest_sha256": manifest_hash,
        "root_public_key": public_key_hex(root),
    }, sort_keys=True, separators=(",", ":"))
    tags = [["t", "iaogpt-genesis"], ["d", network_id()]]
    serialized = canonical_json([0, signing_key.public_key_xonly.format().hex(), created, 30078, tags, content])
    event_id = hashlib.sha256(serialized).hexdigest()
    signature = signing_key.sign_schnorr(bytes.fromhex(event_id), aux_randomness=bytes(32)).hex()
    return {
        "id": event_id,
        "pubkey": signing_key.public_key_xonly.format().hex(),
        "created_at": created,
        "kind": 30078,
        "tags": tags,
        "content": content,
        "sig": signature,
    }


async def publish_nostr(relays: list[str], event: dict[str, Any], timeout: float = 8.0) -> dict[str, str]:
    try:
        import websockets
    except ImportError as exc:
        raise RuntimeError("Install the genesis optional dependencies (coincurve, websockets)") from exc

    async def publish(relay: str) -> tuple[str, str]:
        try:
            async with websockets.connect(relay, open_timeout=timeout, close_timeout=2, max_size=64 * 1024) as ws:
                await ws.send(json.dumps(["EVENT", event], separators=(",", ":")))
                deadline = asyncio.get_running_loop().time() + timeout
                while asyncio.get_running_loop().time() < deadline:
                    message = json.loads(await asyncio.wait_for(ws.recv(), timeout=timeout))
                    if isinstance(message, list) and len(message) >= 3 and message[0] == "OK" and message[1] == event["id"]:
                        return relay, "accepted" if message[2] is True else f"rejected:{message[3] if len(message) > 3 else 'unknown'}"
                return relay, "no_ack"
        except Exception as exc:  # each relay is isolated; other relays continue
            return relay, f"unavailable:{type(exc).__name__}"

    results = await asyncio.gather(*(publish(relay) for relay in relays), return_exceptions=False)
    return dict(results)


def init_root(path: Path) -> None:
    if path.exists():
        raise FileExistsError("GENESIS_ROOT_ALREADY_EXISTS; refusing to overwrite")
    path.parent.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    raw = key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
    print(json.dumps({"root_key_file": str(path), "root_public_key": public_key_hex(key), "network_id": network_id()}, indent=2))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init-root", help="create the Ed25519 genesis root; protect this file and back it up offline")
    init.add_argument("--key-file", type=Path, required=True)
    publish = sub.add_parser("publish", help="publish a signed manifest to IPFS and Nostr")
    publish.add_argument("--key-file", type=Path, required=True)
    publish.add_argument("--ipfs-api", default=os.getenv("IAOGPT_IPFS_API", "http://127.0.0.1:5001"))
    publish.add_argument("--source", action="append", required=True, help="HTTPS, dns+txt, or IPFS discovery URI")
    publish.add_argument("--relay", action="append", default=[])
    publish.add_argument("--ttl", type=int, default=7 * 24 * 60 * 60)
    args = parser.parse_args()
    try:
        if args.command == "init-root":
            init_root(args.key_file)
            return 0
        key = load_root(args.key_file)
        manifest = create_manifest(key, args.source, args.ttl)
        encoded = canonical_json(manifest)
        if len(encoded) > MAX_MANIFEST_BYTES:
            raise ValueError("GENESIS_MANIFEST_TOO_LARGE")
        cid = ipfs_add(args.ipfs_api, encoded)
        digest = hashlib.sha256(encoded).hexdigest()
        event = nostr_event(cid, digest, key, os.getenv("IAOGPT_NOSTR_ANNOUNCER_SECRET_HEX", "")) if args.relay else None\n        relay_results = asyncio.run(publish_nostr(args.relay, event)) if event else {}
        print(json.dumps({
            "network_id": network_id(),
            "manifest_cid": cid,
            "manifest_sha256": digest,
            "root_public_key": public_key_hex(key),
            "nostr_event_id": event["id"] if event else None,
            "relay_results": relay_results,
            "membership_granted": False,
            "node_started": False,
        }, indent=2))
        return 0 if not args.relay or any(value == "accepted" for value in relay_results.values()) else 2
    except (OSError, ValueError, RuntimeError, urllib.error.URLError) as exc:
        print(f"IAOGPT_GENESIS_PUBLISH_FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
