#!/usr/bin/env python3
"""Structural checks for IAOGPT's multi-operator genesis bootstrap manifest.

This module deliberately does not claim cryptographic signature verification or
network reachability. Those are runtime gates and must be proved separately.
"""
from __future__ import annotations

import ipaddress
import json
import re
import sys
from pathlib import Path


HEX_32 = re.compile(r"^[0-9a-f]{64}$")
HEX_64 = re.compile(r"^[0-9a-f]{128}$")
ALLOWED_PREFIXES = ("/dns4/", "/dns6/", "/dnsaddr/", "/ip4/", "/ip6/", "/onion3/")


def validate_manifest(data: dict) -> list[str]:
    errors: list[str] = []
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        return ["schema_version must be 1"]

    network_id = data.get("network_id")
    if not isinstance(network_id, str) or not network_id.strip():
        errors.append("network_id is required")

    peers = data.get("bootstrap_peers")
    if not isinstance(peers, list) or len(peers) < 2:
        errors.append("at least two independently operated bootstrap peers are required")
        return errors

    peer_ids: set[str] = set()
    operators: set[str] = set()
    hosts: set[str] = set()

    for index, peer in enumerate(peers):
        prefix = f"bootstrap_peers[{index}]"
        if not isinstance(peer, dict):
            errors.append(f"{prefix} must be an object")
            continue

        peer_id = peer.get("peer_id")
        if not isinstance(peer_id, str) or len(peer_id) < 20 or "/p2p/" in peer_id:
            errors.append(f"{prefix}.peer_id must be a PeerID, not a multiaddress")
        elif peer_id in peer_ids:
            errors.append(f"{prefix}.peer_id is duplicated")
        else:
            peer_ids.add(peer_id)

        operator = peer.get("operator_id")
        if not isinstance(operator, str) or not operator.strip():
            errors.append(f"{prefix}.operator_id is required")
        else:
            operators.add(operator)

        address = peer.get("multiaddr")
        if not isinstance(address, str) or not address.startswith(ALLOWED_PREFIXES) or "/p2p/" not in address:
            errors.append(f"{prefix}.multiaddr must be a public DNS/IP/onion multiaddress ending in /p2p/")
        else:
            parts = address.split("/")
            protocol = parts[1] if len(parts) > 2 else ""
            raw_host = parts[2] if len(parts) > 2 else ""
            # IPv6 literals contain colons; never split them as host:port.
            host = raw_host if protocol == "ip6" else raw_host.split(":", 1)[0]
            if not host or host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
                errors.append(f"{prefix}.multiaddr must use a public routable host")
            else:
                try:
                    parsed_ip = ipaddress.ip_address(host)
                    if not parsed_ip.is_global:
                        errors.append(f"{prefix}.multiaddr must not point to loopback, private, reserved, or non-global IP space")
                except ValueError:
                    labels = host.rstrip(".").lower().split(".")
                    if len(labels) < 2 or any(not label or len(label) > 63 for label in labels):
                        errors.append(f"{prefix}.multiaddr DNS host is malformed")
            if host in hosts:
                errors.append(f"{prefix}.multiaddr host is duplicated")
            hosts.add(host)

        public_key = peer.get("public_key_ed25519")
        signature = peer.get("descriptor_signature")
        if not isinstance(public_key, str) or not HEX_32.fullmatch(public_key):
            errors.append(f"{prefix}.public_key_ed25519 must contain 32-byte lowercase hex")
        if not isinstance(signature, str) or not HEX_64.fullmatch(signature):
            errors.append(f"{prefix}.descriptor_signature must contain 64-byte lowercase hex")

    if len(peer_ids) < 2:
        errors.append("two distinct PeerIDs are required")
    if len(operators) < 2:
        errors.append("two distinct independent operator_id values are required")
    if len(hosts) < 2:
        errors.append("two distinct public bootstrap hosts are required")
    return errors


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: validate_genesis_manifest.py PATH", file=sys.stderr)
        return 2
    path = Path(sys.argv[1])
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"MANIFEST_INVALID: {exc}", file=sys.stderr)
        return 2

    errors = validate_manifest(data)
    if errors:
        for error in errors:
            print(f"BLOCKED: {error}", file=sys.stderr)
        return 1

    print("STRUCTURE_VALID_SIGNATURES_UNVERIFIED_NETWORK_UNVERIFIED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
