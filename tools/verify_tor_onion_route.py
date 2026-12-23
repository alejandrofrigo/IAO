"""Verify an IAOGPT onion endpoint through an independent Tor SOCKS5 client."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import socket
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from omega.federation_identity import load_or_create_key

DOMAIN = b"IAOGPT_TOR_ONION_ROUTE_RECEIPT_V1\x00"
SCHEMA = "IAOGPT_TOR_ONION_ROUTE_RECEIPT_V1"


def _node_id(public_raw: bytes) -> str:
    return hashlib.sha256(public_raw).hexdigest()[:16]


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        part = sock.recv(size - len(chunks))
        if not part:
            raise ConnectionError("TOR_SOCKS_TRUNCATED_REPLY")
        chunks.extend(part)
    return bytes(chunks)


def verify_onion_tcp_route(
    socks_host: str, socks_port: int, onion_hostname: str, onion_port: int = 4001,
    *, timeout: float = 20.0,
) -> dict[str, Any]:
    """Use SOCKS5 remote DNS to prove this client reached the onion service TCP port."""
    if not re.fullmatch(r"[a-z2-7]{56}\.onion", onion_hostname):
        raise ValueError("INVALID_V3_ONION_HOSTNAME")
    if not 1 <= onion_port <= 65535 or not 1 <= socks_port <= 65535:
        raise ValueError("INVALID_PORT")
    if not 0 < timeout <= 60:
        raise ValueError("INVALID_TIMEOUT")
    started = time.monotonic()
    with socket.create_connection((socks_host, socks_port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        greeting = _recv_exact(sock, 2)
        if greeting != b"\x05\x00":
            raise ConnectionError("TOR_SOCKS_NO_ANONYMOUS_AUTH")
        domain = onion_hostname.encode("ascii")
        request = b"\x05\x01\x00\x03" + bytes([len(domain)]) + domain + onion_port.to_bytes(2, "big")
        sock.sendall(request)
        header = _recv_exact(sock, 4)
        if len(header) != 4 or header[0] != 5:
            raise ConnectionError("TOR_SOCKS_INVALID_CONNECT_REPLY")
        if header[1] != 0:
            raise ConnectionError(f"TOR_ONION_ROUTE_FAILED_SOCKS_CODE_{header[1]}")
        atyp = header[3]
        if atyp == 1:
            remainder = _recv_exact(sock, 4 + 2)
        elif atyp == 4:
            remainder = _recv_exact(sock, 16 + 2)
        elif atyp == 3:
            size = _recv_exact(sock, 1)
            if len(size) != 1:
                raise ConnectionError("TOR_SOCKS_TRUNCATED_DOMAIN_REPLY")
            remainder = _recv_exact(sock, size[0] + 2)
        else:
            raise ConnectionError("TOR_SOCKS_UNKNOWN_ADDRESS_TYPE")
        if not remainder:
            raise ConnectionError("TOR_SOCKS_TRUNCATED_REPLY")
    return {
        "schema": SCHEMA,
        "status": "ONION_TCP_ROUTE_VERIFIED",
        "onion_hostname": onion_hostname,
        "onion_port": onion_port,
        "socks_proxy": f"{socks_host}:{socks_port}",
        "elapsed_ms": round((time.monotonic() - started) * 1000, 2),
        "verified_at": time.time(),
    }


def sign_route_receipt(result: dict[str, Any], identity_file: str | Path) -> dict[str, Any]:
    key = load_or_create_key(identity_file)
    public_raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    body = {**result, "node_id": _node_id(public_raw), "public_key": public_raw.hex()}
    signature = key.sign(DOMAIN + json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode())
    return {**body, "signature": base64.b64encode(signature).decode("ascii")}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socks-host", default=os.environ.get("IAO_TOR_SOCKS_HOST", "127.0.0.1"))
    parser.add_argument("--socks-port", type=int, default=int(os.environ.get("IAO_TOR_SOCKS_PORT", "9050")))
    parser.add_argument("--onion", default=os.environ.get("IAO_ONION_HOSTNAME", ""))
    parser.add_argument("--port", type=int, default=4001)
    parser.add_argument("--identity", default=os.environ.get("IAO_NODE_IDENTITY_FILE", "/var/lib/iao/federation-node-ed25519.key"))
    parser.add_argument("--output", default=os.environ.get("IAO_TOR_ROUTE_RECEIPT", "/var/lib/iao/federation/tor-route-receipt.json"))
    args = parser.parse_args()
    result = verify_onion_tcp_route(args.socks_host, args.socks_port, args.onion, args.port)
    receipt = sign_route_receipt(result, args.identity)
    destination = Path(args.output)
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    temporary.write_text(json.dumps(receipt, sort_keys=True), encoding="utf-8")
    os.chmod(temporary, 0o600)
    os.replace(temporary, destination)
    print(json.dumps({k: v for k, v in receipt.items() if k != "signature"}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
