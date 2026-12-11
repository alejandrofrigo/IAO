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
import ipaddress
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
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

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



def _is_lower_hex(value: str, length: int) -> bool:
    return len(value) == length and all(char in "0123456789abcdef" for char in value)


def verify_manifest(manifest: dict[str, Any], trusted_root_hex: str) -> None:
    signature_hex = manifest.get("signature")
    if not isinstance(signature_hex, str) or not _is_lower_hex(signature_hex, 128):
        raise ValueError("GENESIS_SIGNATURE_ENCODING_INVALID")
    if (not _is_lower_hex(trusted_root_hex, 64)
            or manifest.get("root_public_key") != trusted_root_hex):
        raise ValueError("GENESIS_TRUSTED_ROOT_MISMATCH")
    body = dict(manifest)
    body.pop("signature", None)
    if body.get("schema") != "iaogpt-network-genesis" or body.get("version") != 1:
        raise ValueError("GENESIS_SCHEMA_INVALID")
    if body.get("network_id") != network_id() or body.get("protocol") != PROTOCOL:
        raise ValueError("GENESIS_NETWORK_PROTOCOL_INVALID")
    sources = body.get("discovery_sources")
    if (not isinstance(sources, list) or not 1 <= len(sources) <= 16
            or any(not isinstance(source, str) or not source or len(source) > 512 for source in sources)
            or len(set(sources)) != len(sources)):
        raise ValueError("GENESIS_SOURCES_INVALID")
    for source in sources:
        parsed = urllib.parse.urlsplit(source)
        if parsed.scheme == "https":
            try:
                ipaddress.ip_address(parsed.hostname or "")
                is_ip_literal = True
            except ValueError:
                is_ip_literal = False
            try:
                parsed.port
                port_valid = True
            except ValueError:
                port_valid = False
            if (not parsed.hostname or is_ip_literal or not port_valid or parsed.username or parsed.password
                    or parsed.query or parsed.fragment or "." not in parsed.hostname
                    or not any(char.isalpha() for char in parsed.hostname)
                    or parsed.hostname.endswith((".local", ".localhost", ".internal", ".test", ".invalid"))):
                raise ValueError("GENESIS_HTTPS_SOURCE_INVALID")
        elif parsed.scheme == "dns+txt":
            if not parsed.netloc or parsed.path or parsed.query or parsed.fragment:
                raise ValueError("GENESIS_DNS_SOURCE_INVALID")
        elif parsed.scheme == "ipfs":
            if not parsed.netloc or parsed.path or parsed.query or parsed.fragment:
                raise ValueError("GENESIS_IPFS_SOURCE_INVALID")
        else:
            raise ValueError("GENESIS_SOURCE_SCHEME_INVALID")
    created, expires = body.get("created_at"), body.get("expires_at")
    now = int(time.time())
    if (not isinstance(created, int) or not isinstance(expires, int) or created > now
            or expires <= now or expires - created > MAX_MANIFEST_TTL):
        raise ValueError("GENESIS_MANIFEST_TIME_INVALID")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(trusted_root_hex)).verify(
            bytes.fromhex(signature_hex), GENESIS_DOMAIN + canonical_json(body)
        )
    except Exception as exc:
        raise ValueError("GENESIS_SIGNATURE_INVALID") from exc


def ipfs_add(api: str, manifest: bytes, timeout: float = 15.0) -> str:
    parsed_api = urllib.parse.urlsplit(api)
    if (parsed_api.scheme not in ("http", "https") or not parsed_api.hostname
            or parsed_api.username or parsed_api.password or parsed_api.query or parsed_api.fragment):
        raise ValueError("IPFS_API_URL_INVALID")
    if parsed_api.scheme == "http" and parsed_api.hostname not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError("IPFS_REMOTE_API_REQUIRES_HTTPS")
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
            parsed = urllib.parse.urlsplit(relay)
            if parsed.scheme != "wss" or not parsed.hostname or parsed.username or parsed.password:
                return relay, "rejected:WSS_URL_REQUIRED"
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



def verify_nostr_event(event: dict[str, Any]) -> bool:
    try:
        from coincurve import PublicKeyXOnly
        pubkey = event["pubkey"]
        signature = event["sig"]
        event_id = event["id"]
        tags = event["tags"]
        content = event["content"]
        created = event["created_at"]
        kind = event["kind"]
        now = int(time.time())
        if (not isinstance(pubkey, str) or not _is_lower_hex(pubkey, 64)
                or not isinstance(signature, str) or not _is_lower_hex(signature, 128)
                or not isinstance(event_id, str) or not _is_lower_hex(event_id, 64)
                or not isinstance(tags, list) or len(tags) > 64
                or any(not isinstance(tag, list) or not 1 <= len(tag) <= 8
                       or any(not isinstance(item, str) or len(item) > 256 for item in tag)
                       for tag in tags)
                or not isinstance(content, str) or len(content.encode("utf-8")) > MAX_MANIFEST_BYTES
                or not isinstance(created, int) or isinstance(created, bool)
                or created <= 0 or created > now + 300
                or now - created > 7 * 24 * 60 * 60 or kind != 30078):
            return False
        serialized = canonical_json([0, pubkey, created, kind, tags, content])
        calculated = hashlib.sha256(serialized).hexdigest()
        if calculated != event_id:
            return False
        return PublicKeyXOnly(bytes.fromhex(pubkey)).verify(
            bytes.fromhex(signature), bytes.fromhex(event_id)
        )
    except (ImportError, KeyError, TypeError, ValueError):
        return False


def fetch_ipfs_manifest(cid: str, gateways: list[str], timeout: float = 10.0) -> bytes:
    if (not isinstance(cid, str) or not cid.isascii() or not 10 <= len(cid) <= 128
            or not cid.isalnum()):
        raise ValueError("IPFS_CID_INVALID")
    from urllib.request import HTTPRedirectHandler, build_opener

    class RejectRedirect(HTTPRedirectHandler):
        def redirect_request(self, request, response, code, message, headers, new_url):
            return None

    def fetch(gateway: str) -> bytes:
        parsed = urllib.parse.urlsplit(gateway)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("IPFS_GATEWAY_MUST_BE_HTTPS")
        url = gateway.rstrip("/") + "/ipfs/" + cid
        request = urllib.request.Request(url, headers={"Accept": "application/json"})
        with build_opener(RejectRedirect).open(request, timeout=timeout) as response:
            if response.status != 200:
                raise RuntimeError(f"IPFS_GATEWAY_HTTP_{response.status}")
            data = response.read(MAX_MANIFEST_BYTES + 1)
        if len(data) > MAX_MANIFEST_BYTES:
            raise ValueError("GENESIS_MANIFEST_TOO_LARGE")
        return data

    if not gateways:
        raise ValueError("IPFS_GATEWAYS_REQUIRED")
    errors = []
    for gateway in gateways:
        try:
            return fetch(gateway)
        except Exception as exc:
            errors.append(type(exc).__name__)
    raise RuntimeError("IPFS_GATEWAYS_UNAVAILABLE:" + ",".join(errors))


async def fetch_nostr_events(relays: list[str], timeout: float = 8.0, tag: str = "iaogpt-genesis") -> list[dict[str, Any]]:
    try:
        import websockets
    except ImportError as exc:
        raise RuntimeError("Install genesis dependencies: websockets") from exc

    async def read_relay(relay: str) -> list[dict[str, Any]]:
        parsed = urllib.parse.urlsplit(relay)
        if parsed.scheme != "wss" or not parsed.hostname or parsed.username or parsed.password:
            return []
        subscription = "iaogpt-" + secrets.token_hex(8)
        events: list[dict[str, Any]] = []
        try:
            async with websockets.connect(relay, open_timeout=timeout, close_timeout=2,
                                          max_size=MAX_MANIFEST_BYTES) as ws:
                await ws.send(json.dumps(["REQ", subscription, {
                    "kinds": [30078], "#t": [tag],
                    "#d": [network_id()], "limit": 32,
                }], separators=(",", ":")))
                deadline = asyncio.get_running_loop().time() + timeout
                while asyncio.get_running_loop().time() < deadline:
                    remaining = max(0.1, deadline - asyncio.get_running_loop().time())
                    raw = await asyncio.wait_for(ws.recv(), timeout=remaining)
                    message = json.loads(raw)
                    if isinstance(message, list) and len(message) >= 2:
                        if message[0] == "EOSE" and message[1] == subscription:
                            break
                        if (message[0] == "EVENT" and message[1] == subscription
                                and isinstance(message[2], dict)):
                            events.append(message[2])
                try:
                    await ws.send(json.dumps(["CLOSE", subscription]))
                except Exception:
                    pass
        except Exception:
            return []
        return events

    batches = await asyncio.gather(*(read_relay(relay) for relay in relays), return_exceptions=True)
    return [event for batch in batches if isinstance(batch, list) for event in batch]



def _base58btc(raw: bytes) -> str:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = int.from_bytes(raw, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = alphabet[remainder] + encoded
    leading = len(raw) - len(raw.lstrip(b"\0"))
    return "1" * leading + encoded


def verify_peer_announcement(announcement: dict[str, Any], expected_network_id: str) -> bool:
    try:
        if not isinstance(announcement, dict):
            return False
        signature_hex = announcement.get("signature")
        public_hex = announcement.get("public_key")
        peer_id = announcement.get("peer_id")
        if (not isinstance(signature_hex, str) or not _is_lower_hex(signature_hex, 128)
                or not isinstance(public_hex, str) or not _is_lower_hex(public_hex, 64)
                or announcement.get("schema") != "iaogpt-peer-announcement"
                or announcement.get("version") != 1
                or announcement.get("network_id") != expected_network_id
                or announcement.get("protocol_version") != "1.0"
                or announcement.get("remote_code_execution") is not False
                or announcement.get("private_data_access") is not False):
            return False
        public_bytes = bytes.fromhex(public_hex)
        protobuf = bytes([0x08, 0x01, 0x12, 0x20]) + public_bytes
        derived_peer = _base58btc(bytes([0x00, len(protobuf)]) + protobuf)
        if peer_id != derived_peer:
            return False
        created, expires = announcement.get("created_at"), announcement.get("expires_at")
        now = int(time.time())
        if (not isinstance(created, int) or not isinstance(expires, int)
                or created <= 0 or created > now or expires <= now
                or expires <= created or expires - created > 7 * 24 * 60 * 60):
            return False
        addresses = announcement.get("multiaddrs")
        if (not isinstance(addresses, list) or not 1 <= len(addresses) <= 16
                or any(not isinstance(value, str) or len(value) > 512
                       or not value.endswith("/p2p/" + peer_id) for value in addresses)
                or len(set(addresses)) != len(addresses)):
            return False
        body = dict(announcement)
        body.pop("signature", None)
        Ed25519PublicKey.from_public_bytes(public_bytes).verify(
            bytes.fromhex(signature_hex),
            b"IAOGPT-PEER-ANNOUNCEMENT-V1\0" + canonical_json(body),
        )
        return True
    except (ValueError, TypeError, KeyError, InvalidSignature):
        return False


async def discover_nodes(relays: list[str]) -> list[dict[str, Any]]:
    events = await fetch_nostr_events(relays, tag="iaogpt-node")
    found: dict[str, dict[str, Any]] = {}
    for event in events:
        if not verify_nostr_event(event):
            continue
        try:
            if (event.get("kind") != 30078
                    or ["t", "iaogpt-node"] not in event.get("tags", [])
                    or ["d", network_id()] not in event.get("tags", [])):
                continue
            content = json.loads(event["content"])
            if (content.get("schema") != "iaogpt-node-announcement"
                    or content.get("version") != 1
                    or content.get("network_id") != network_id()):
                continue
            announcement = content.get("peer_announcement")
            if not verify_peer_announcement(announcement, network_id()):
                continue
            found[announcement["peer_id"]] = {
                "peer_announcement": announcement,
                "nostr_event_id": event["id"],
                "discovery_status": "FOUND_AUTHENTICATED_IDENTITY_NOT_ADMITTED",
            }
        except (ValueError, TypeError, KeyError):
            continue
    return list(found.values())


async def publish_node_announcement(relays: list[str], announcement: dict[str, Any]) -> dict[str, str]:
    if not verify_peer_announcement(announcement, network_id()):
        raise ValueError("PEER_ANNOUNCEMENT_SIGNATURE_OR_NETWORK_INVALID")
    secret = os.getenv("IAOGPT_NOSTR_ANNOUNCER_SECRET_HEX", "")
    if not _is_lower_hex(secret, 64):
        raise ValueError("IAOGPT_NOSTR_ANNOUNCER_SECRET_HEX_REQUIRED")
    from coincurve import PrivateKey
    signing_key = PrivateKey(bytes.fromhex(secret))
    created = int(time.time())
    content = canonical_json({
        "schema": "iaogpt-node-announcement", "version": 1,
        "network_id": network_id(), "peer_announcement": announcement,
    }).decode()
    tags = [["t", "iaogpt-node"], ["d", network_id()]]
    serialized = canonical_json([0, signing_key.public_key_xonly.format().hex(),
                                 created, 30078, tags, content])
    event_id = hashlib.sha256(serialized).hexdigest()
    event = {
        "id": event_id, "pubkey": signing_key.public_key_xonly.format().hex(),
        "created_at": created, "kind": 30078, "tags": tags, "content": content,
        "sig": signing_key.sign_schnorr(bytes.fromhex(event_id), aux_randomness=bytes(32)).hex(),
    }
    return await publish_nostr(relays, event)


def _fetch_local_peer_announcement(identity_url: str) -> dict[str, Any]:
    parsed = urllib.parse.urlsplit(identity_url)
    try:
        host = ipaddress.ip_address(parsed.hostname or "")
    except ValueError as exc:
        raise ValueError("LOCAL_IDENTITY_URL_MUST_USE_LOOPBACK_IP") from exc
    if parsed.scheme != "http" or not host.is_loopback or parsed.username or parsed.password:
        raise ValueError("LOCAL_IDENTITY_URL_MUST_BE_LOOPBACK_HTTP")
    request = urllib.request.Request(identity_url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=5) as response:
        payload = json.loads(response.read(16 * 1024))
    announcement = payload.get("signed_peer_announcement")
    if not verify_peer_announcement(announcement, network_id()):
        raise ValueError("LOCAL_NODE_PEER_ANNOUNCEMENT_INVALID")
    return announcement


def _public_dialable_multiaddr(value: str, peer_id: str) -> bool:
    if not isinstance(value, str) or len(value) > 512 or not value.endswith("/p2p/" + peer_id):
        return False
    parts = value.strip("/").split("/")
    if (len(parts) not in (6, 7) or parts[0] not in ("ip4", "ip6")
            or parts[2] not in ("tcp", "udp")):
        return False
    try:
        address = ipaddress.ip_address(parts[1])
        port = int(parts[3])
    except ValueError:
        return False
    suffix_ok = (
        (parts[2] == "tcp" and len(parts) == 6 and parts[4:] == ["p2p", peer_id])
        or (parts[2] == "udp" and len(parts) == 7
            and parts[4:] == ["quic-v1", "p2p", peer_id])
    )
    return address.is_global and 1 <= port <= 65535 and suffix_ok


def _post_local_admission(control_url: str, token: str, multiaddr: str,
                          timeout: float = 35.0) -> dict[str, Any]:
    parsed = urllib.parse.urlsplit(control_url)
    try:
        host = ipaddress.ip_address(parsed.hostname or "")
    except ValueError as exc:
        raise ValueError("LOCAL_CONTROL_URL_MUST_USE_LOOPBACK_IP") from exc
    if parsed.scheme != "http" or not host.is_loopback or parsed.username or parsed.password:
        raise ValueError("LOCAL_CONTROL_URL_MUST_BE_LOOPBACK_HTTP")
    request = urllib.request.Request(
        control_url.rstrip("/") + "/fed/v1/connect",
        data=canonical_json({"multiaddr": multiaddr}),
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = json.loads(response.read(8192))
        if response.status != 200 or payload.get("status") != "ADMITTED":
            raise RuntimeError("LOCAL_NODE_DID_NOT_ADMIT_PEER")
        return payload


async def supervise_nodes(relays: list[str], control_url: str, interval: int,
                           max_candidates: int, state_file: Path,
                           publish_self: bool, identity_url: str) -> None:
    token = os.getenv("IAO_LOCAL_CONTROL_TOKEN", "")
    if len(token) < 32:
        raise ValueError("IAO_LOCAL_CONTROL_TOKEN_MUST_BE_AT_LEAST_32_CHARACTERS")
    parsed = urllib.parse.urlsplit(control_url)
    try:
        control_host = ipaddress.ip_address(parsed.hostname or "")
    except ValueError as exc:
        raise ValueError("LOCAL_CONTROL_URL_MUST_USE_LOOPBACK_IP") from exc
    if parsed.scheme != "http" or not control_host.is_loopback:
        raise ValueError("LOCAL_CONTROL_URL_MUST_BE_LOOPBACK_HTTP")

    state_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        saved = json.loads(state_file.read_text())
        if (not isinstance(saved, dict)
                or saved.get("schema") != "iaogpt-discovery-state" or saved.get("version") != 1
                or not isinstance(saved.get("admitted_peer_ids"), list)
                or any(not isinstance(peer, str) or not peer for peer in saved["admitted_peer_ids"])):
            raise ValueError("DISCOVERY_STATE_FILE_SCHEMA_INVALID")
        admitted: set[str] = set(saved["admitted_peer_ids"])
    except FileNotFoundError:
        admitted = set()
    except (ValueError, TypeError, OSError):
        raise ValueError("DISCOVERY_STATE_FILE_INVALID")
    retry_after: dict[str, float] = {}
    loop = asyncio.get_running_loop()
    last_self_publish = 0.0
    self_peer_id = None
    while True:
        if publish_self and loop.time() - last_self_publish >= 1800:
            try:
                own_announcement = await asyncio.to_thread(_fetch_local_peer_announcement, identity_url)
                self_peer_id = own_announcement["peer_id"]
                relay_results = await publish_node_announcement(relays, own_announcement)
                if any(value == "accepted" for value in relay_results.values()):
                    last_self_publish = loop.time()
                print(json.dumps({"self_peer_id": self_peer_id,
                                  "publication": relay_results}), flush=True)
            except Exception as exc:
                print(json.dumps({"self_publication":"RETRY_PENDING",
                                  "reason":type(exc).__name__}), flush=True)
                last_self_publish = loop.time() - 1500
        candidates = await discover_nodes(relays)
        attempted = 0
        for candidate in candidates:
            announcement = candidate["peer_announcement"]
            peer_id = announcement["peer_id"]
            # Persisted admission is historical state, not proof of current reachability.
            # Re-run the authenticated handshake periodically so a restarted/offline peer
            # can be re-established without deleting local state or operator intervention.
            if peer_id == self_peer_id or retry_after.get(peer_id, 0) > loop.time():
                continue
            addresses = [address for address in announcement["multiaddrs"]
                         if _public_dialable_multiaddr(address, peer_id)]
            for address in addresses:
                if attempted >= max_candidates:
                    break
                attempted += 1
                try:
                    result = await asyncio.to_thread(
                        _post_local_admission, control_url, token, address
                    )
                    if result.get("status") == "ADMITTED":
                        admitted.add(peer_id)
                        # Avoid hammering a healthy peer; reconcile it again after five minutes.
                        retry_after[peer_id] = loop.time() + max(interval, 300)
                        temporary = state_file.with_suffix(state_file.suffix + ".tmp")
                        temporary.write_bytes(canonical_json({
                            "schema": "iaogpt-discovery-state", "version": 1,
                            "admitted_peer_ids": sorted(admitted),
                        }) + b"\n")
                        os.replace(temporary, state_file)
                        print(json.dumps({
                            "peer_id": peer_id, "status": "ADMITTED",
                            "multiaddr": address, "membership_source": "signed_peer_announcement",
                        }), flush=True)
                        break
                except Exception as exc:
                    print(json.dumps({
                        "peer_id": peer_id, "status": "RETRY_PENDING",
                        "reason": type(exc).__name__,
                    }), flush=True)
                    retry_after[peer_id] = loop.time() + min(interval * 5, 900)
            if not addresses:
                retry_after[peer_id] = loop.time() + min(interval * 5, 900)
            if attempted >= max_candidates:
                break
        await asyncio.sleep(interval)


async def discover_genesis(relays: list[str], gateways: list[str],
                           trusted_root_hex: str) -> dict[str, Any]:
    events = await fetch_nostr_events(relays)
    errors = []
    for event in events:
        if not verify_nostr_event(event):
            continue
        try:
            if event.get("kind") != 30078 or ["t", "iaogpt-genesis"] not in event.get("tags", []):
                continue
            if ["d", network_id()] not in event.get("tags", []):
                continue
            announcement = json.loads(event["content"])
            if (announcement.get("schema") != "iaogpt-genesis-announcement"
                    or announcement.get("version") != 1
                    or announcement.get("network_id") != network_id()):
                continue
            cid = announcement.get("manifest_cid")
            digest = announcement.get("manifest_sha256")
            if not isinstance(digest, str) or not _is_lower_hex(digest, 64):
                continue
            encoded = await asyncio.to_thread(fetch_ipfs_manifest, cid, gateways)
            if hashlib.sha256(encoded).hexdigest() != digest:
                continue
            manifest = json.loads(encoded)
            verify_manifest(manifest, trusted_root_hex)
            if manifest.get("root_public_key") != announcement.get("root_public_key"):
                continue
            return {"manifest": manifest, "manifest_cid": cid,
                    "manifest_sha256": digest, "source_event_id": event["id"]}
        except Exception as exc:
            errors.append(type(exc).__name__)
    raise RuntimeError("NO_VALID_SIGNED_GENESIS_FOUND:" + ",".join(errors[:8]))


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
    init = sub.add_parser("init-root", help="create the Ed25519 genesis root; protect this file offline")
    init.add_argument("--key-file", type=Path, required=True)
    sign = sub.add_parser("create-manifest", help="sign a manifest locally; no network publication")
    sign.add_argument("--key-file", type=Path, required=True)
    sign.add_argument("--output", type=Path, required=True)
    sign.add_argument("--source", action="append", required=True)
    sign.add_argument("--ttl", type=int, default=7 * 24 * 60 * 60)
    publish = sub.add_parser("publish", help="publish a pre-signed manifest to IPFS and Nostr")
    publish.add_argument("--manifest-file", type=Path, required=True)
    publish.add_argument("--trusted-root-public-key", required=True)
    publish.add_argument("--ipfs-api", default=os.getenv("IAOGPT_IPFS_API", "http://127.0.0.1:5001"))
    publish.add_argument("--relay", action="append", default=[])
    discover = sub.add_parser("discover", help="find and verify a signed genesis through Nostr and IPFS")
    discover.add_argument("--trusted-root-public-key", required=True)
    discover.add_argument("--relay", action="append", required=True)
    discover.add_argument("--gateway", action="append", default=["https://ipfs.io", "https://dweb.link"])
    publish_node = sub.add_parser("publish-node", help="publish a self-signed P2P node announcement")
    publish_node.add_argument("--announcement-file", type=Path, required=True)
    publish_node.add_argument("--relay", action="append", required=True)
    discover_nodes_cmd = sub.add_parser("discover-nodes", help="find and verify signed IAOGPT node announcements")
    discover_nodes_cmd.add_argument("--relay", action="append", required=True)
    supervise = sub.add_parser("supervise-nodes", help="continuously discover and admit verified public peers")
    supervise.add_argument("--relay", action="append", required=True)
    supervise.add_argument("--control-url", default="http://127.0.0.1:8080")
    supervise.add_argument("--interval", type=int, default=60)
    supervise.add_argument("--max-candidates", type=int, default=8)
    supervise.add_argument("--state-file", type=Path,
                           default=Path(os.getenv("IAO_DISCOVERY_STATE_FILE",
                                                  "/var/lib/iao-edge/discovery-state.json")))
    supervise.add_argument("--publish-self", action="store_true",
                           help="publish this node's signed /fed/v1/identity announcement")
    supervise.add_argument("--identity-url", default="http://127.0.0.1:8080/fed/v1/identity")
    args = parser.parse_args()
    try:
        if args.command == "init-root":
            init_root(args.key_file)
            return 0
        if args.command == "create-manifest":
            key = load_root(args.key_file)
            manifest = create_manifest(key, args.source, args.ttl)
            encoded = canonical_json(manifest)
            if len(encoded) > MAX_MANIFEST_BYTES:
                raise ValueError("GENESIS_MANIFEST_TOO_LARGE")
            args.output.parent.mkdir(parents=True, exist_ok=True)
            descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(encoded + b"\n")
            print(json.dumps({"manifest_file": str(args.output), "root_public_key": public_key_hex(key),
                              "network_id": network_id()}, indent=2))
            return 0

        if args.command == "discover":
            result = asyncio.run(discover_genesis(args.relay, args.gateway,
                                                  args.trusted_root_public_key.lower()))
            print(json.dumps(result, indent=2))
            return 0
        if args.command == "publish-node":
            announcement = json.loads(args.announcement_file.read_bytes())
            relay_results = asyncio.run(publish_node_announcement(args.relay, announcement))
            print(json.dumps({"peer_id": announcement["peer_id"], "relay_results": relay_results,
                              "membership_granted": False}, indent=2))
            return 0 if any(value == "accepted" for value in relay_results.values()) else 2
        if args.command == "discover-nodes":
            result = asyncio.run(discover_nodes(args.relay))
            print(json.dumps(result, indent=2))
            return 0
        if args.command == "supervise-nodes":
            if args.interval < 15 or not 1 <= args.max_candidates <= 64:
                raise ValueError("SUPERVISOR_INTERVAL_OR_CANDIDATE_LIMIT_INVALID")
            asyncio.run(supervise_nodes(args.relay, args.control_url, args.interval,
                                        args.max_candidates, args.state_file,
                                        args.publish_self, args.identity_url))
            return 0

        encoded = args.manifest_file.read_bytes()
        if len(encoded) > MAX_MANIFEST_BYTES:
            raise ValueError("GENESIS_MANIFEST_TOO_LARGE")
        manifest = json.loads(encoded)
        verify_manifest(manifest, args.trusted_root_public_key.lower())
        cid = ipfs_add(args.ipfs_api, encoded)
        digest = hashlib.sha256(encoded).hexdigest()
        relay_results: dict[str, str] = {}
        event_id = None
        if args.relay:
            secret = os.getenv("IAOGPT_NOSTR_ANNOUNCER_SECRET_HEX", "")
            if len(secret) != 64:
                raise ValueError("IAOGPT_NOSTR_ANNOUNCER_SECRET_HEX_REQUIRED")
            from coincurve import PrivateKey
            signing_key = PrivateKey(bytes.fromhex(secret))
            created = int(time.time())
            content = json.dumps({
                "schema": "iaogpt-genesis-announcement", "version": 1,
                "network_id": manifest["network_id"], "manifest_cid": cid,
                "manifest_sha256": digest, "root_public_key": manifest["root_public_key"],
            }, sort_keys=True, separators=(",", ":"))
            tags = [["t", "iaogpt-genesis"], ["d", manifest["network_id"]]]
            serialized = canonical_json([0, signing_key.public_key_xonly.format().hex(),
                                         created, 30078, tags, content])
            event_id = hashlib.sha256(serialized).hexdigest()
            event = {
                "id": event_id, "pubkey": signing_key.public_key_xonly.format().hex(),
                "created_at": created, "kind": 30078, "tags": tags, "content": content,
                "sig": signing_key.sign_schnorr(bytes.fromhex(event_id), aux_randomness=bytes(32)).hex(),
            }
            relay_results = asyncio.run(publish_nostr(args.relay, event))
        print(json.dumps({
            "network_id": manifest["network_id"], "manifest_cid": cid,
            "manifest_sha256": digest, "root_public_key": manifest["root_public_key"],
            "nostr_event_id": event_id, "relay_results": relay_results,
            "membership_granted": False, "node_started": False,
        }, indent=2))
        return 0 if not args.relay or any(value == "accepted" for value in relay_results.values()) else 2
    except (OSError, ValueError, RuntimeError, urllib.error.URLError, json.JSONDecodeError) as exc:
        print(f"IAOGPT_GENESIS_PUBLISH_FAILED: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
