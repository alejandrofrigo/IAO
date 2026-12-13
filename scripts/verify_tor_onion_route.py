#!/usr/bin/env python3
"""Verify an explicitly supplied IAOGPT onion endpoint through a local Tor SOCKS5 proxy.

This performs one TCP connection to the exact operator-supplied onion:port.
It does not scan, enumerate, authenticate to, or execute code on remote hosts.
"""
from __future__ import annotations

import argparse
import json
import socket
import struct
import sys
from datetime import datetime, timezone


def _read_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        part = sock.recv(size - len(chunks))
        if not part:
            raise ConnectionError("TOR_SOCKS_EOF")
        chunks.extend(part)
    return bytes(chunks)


def verify_onion_route(
    onion: str,
    port: int,
    *,
    socks_host: str = "127.0.0.1",
    socks_port: int = 9050,
    timeout: float = 20.0,
) -> dict:
    host = onion.strip().lower()
    if not host.endswith(".onion") or len(host) != 62:
        raise ValueError("TOR_V3_ONION_HOSTNAME_REQUIRED")
    label = host[:-6]
    if any(ch not in "abcdefghijklmnopqrstuvwxyz234567" for ch in label):
        raise ValueError("TOR_V3_ONION_HOSTNAME_INVALID")
    if not 1 <= port <= 65535 or not 1 <= socks_port <= 65535:
        raise ValueError("PORT_OUT_OF_RANGE")

    started = datetime.now(timezone.utc)
    with socket.create_connection((socks_host, socks_port), timeout=timeout) as conn:
        conn.settimeout(timeout)
        conn.sendall(b"\x05\x01\x00")
        if _read_exact(conn, 2) != b"\x05\x00":
            raise ConnectionError("TOR_SOCKS_NO_AUTH_NEGOTIATION_FAILED")

        domain = host.encode("ascii")
        request = (
            b"\x05\x01\x00\x03"
            + bytes((len(domain),))
            + domain
            + struct.pack("!H", port)
        )
        conn.sendall(request)
        header = _read_exact(conn, 4)
        if header[0] != 5:
            raise ConnectionError("TOR_SOCKS_INVALID_VERSION")
        if header[1] != 0:
            raise ConnectionError(f"TOR_SOCKS_CONNECT_FAILED:{header[1]}")
        atyp = header[3]
        if atyp == 1:
            _read_exact(conn, 4)
        elif atyp == 4:
            _read_exact(conn, 16)
        elif atyp == 3:
            _read_exact(conn, _read_exact(conn, 1)[0])
        else:
            raise ConnectionError("TOR_SOCKS_INVALID_ADDRESS_TYPE")
        _read_exact(conn, 2)

    finished = datetime.now(timezone.utc)
    return {
        "schema": "IAOGPT_TOR_ONION_ROUTE_EVIDENCE_V1",
        "onion_hostname": host,
        "target_port": port,
        "tor_socks_proxy": f"{socks_host}:{socks_port}",
        "transport": "tor-socks5",
        "tcp_route_verified": True,
        "application_handshake_verified": False,
        "remote_code_executed": False,
        "started_at": started.isoformat(),
        "completed_at": finished.isoformat(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--onion", required=True, help="Exact operator-provided v3 onion hostname")
    parser.add_argument("--port", type=int, default=4001)
    parser.add_argument("--socks-host", default="127.0.0.1")
    parser.add_argument("--socks-port", type=int, default=9050)
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument("--output")
    args = parser.parse_args()
    try:
        result = verify_onion_route(
            args.onion, args.port, socks_host=args.socks_host,
            socks_port=args.socks_port, timeout=args.timeout,
        )
        exit_code = 0
    except Exception as exc:
        result = {
            "schema": "IAOGPT_TOR_ONION_ROUTE_EVIDENCE_V1",
            "onion_hostname": args.onion,
            "target_port": args.port,
            "tcp_route_verified": False,
            "application_handshake_verified": False,
            "remote_code_executed": False,
            "error": type(exc).__name__ + ":" + str(exc),
            "completed_at": datetime.now(timezone.utc).isoformat(),
        }
        exit_code = 1
    rendered = json.dumps(result, sort_keys=True, indent=2) + "\n"
    if args.output:
        from pathlib import Path
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
