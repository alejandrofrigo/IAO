#!/usr/bin/env python3
"""Per-peer TCP bridge from local libp2p dials through the local Tor SOCKS5 proxy.

Tor onion services accept inbound TCP. libp2p's standard TCP transport does not
speak SOCKS5 itself, so this bridge gives each configured onion peer a local
loopback port and forwards that stream through Tor with remote DNS resolution.
No onion hostname is resolved by the host DNS resolver.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import sys
from dataclasses import dataclass
from typing import Sequence

_ONION = re.compile(r"^[a-z2-7]{56}\.onion$")
_PEER = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{20,100}$")


@dataclass(frozen=True)
class TorPeer:
    onion: str
    peer_id: str
    local_port: int
    remote_port: int = 4001


def parse_peer_map(raw: str) -> list[TorPeer]:
    try:
        values = json.loads(raw or "[]")
    except json.JSONDecodeError as exc:
        raise ValueError("IAO_TOR_BOOTSTRAP_PEERS_INVALID_JSON") from exc
    if not isinstance(values, list) or len(values) > 32:
        raise ValueError("IAO_TOR_BOOTSTRAP_PEERS_INVALID")
    peers: list[TorPeer] = []
    ports: set[int] = set()
    for item in values:
        if not isinstance(item, dict):
            raise ValueError("IAO_TOR_BOOTSTRAP_PEER_INVALID")
        onion = item.get("onion")
        peer_id = item.get("peer_id")
        local_port = item.get("local_port")
        remote_port = item.get("remote_port", 4001)
        if not isinstance(onion, str) or not _ONION.fullmatch(onion):
            raise ValueError("IAO_TOR_ONION_ADDRESS_INVALID")
        if not isinstance(peer_id, str) or not _PEER.fullmatch(peer_id):
            raise ValueError("IAO_TOR_PEER_ID_INVALID")
        if (not isinstance(local_port, int) or isinstance(local_port, bool)
                or not 1024 <= local_port <= 65535 or local_port in ports):
            raise ValueError("IAO_TOR_LOCAL_PORT_INVALID")
        if (not isinstance(remote_port, int) or isinstance(remote_port, bool)
                or not 1 <= remote_port <= 65535):
            raise ValueError("IAO_TOR_REMOTE_PORT_INVALID")
        ports.add(local_port)
        peers.append(TorPeer(onion, peer_id, local_port, remote_port))
    return peers


async def open_tor_stream(
    host: str, port: int, onion: str, remote_port: int,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port), timeout=10,
    )
    try:
        # SOCKS5 no-authentication negotiation.
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        if await asyncio.wait_for(reader.readexactly(2), timeout=10) != b"\x05\x00":
            raise ConnectionError("TOR_SOCKS_AUTH_NEGOTIATION_FAILED")
        # CONNECT with ATYP=DOMAINNAME: Tor resolves the onion service itself.
        domain = onion.encode("ascii")
        request = (
            b"\x05\x01\x00\x03"
            + bytes([len(domain)])
            + domain
            + remote_port.to_bytes(2, "big")
        )
        writer.write(request)
        await writer.drain()
        header = await asyncio.wait_for(reader.readexactly(4), timeout=15)
        if header[0] != 5 or header[1] != 0 or header[2] != 0:
            raise ConnectionError("TOR_SOCKS_CONNECT_FAILED")
        atyp = header[3]
        if atyp == 1:
            await reader.readexactly(4 + 2)
        elif atyp == 4:
            await reader.readexactly(16 + 2)
        elif atyp == 3:
            size = (await reader.readexactly(1))[0]
            await reader.readexactly(size + 2)
        else:
            raise ConnectionError("TOR_SOCKS_ADDRESS_TYPE_INVALID")
        return reader, writer
    except BaseException:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        raise


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while chunk := await reader.read(65536):
            writer.write(chunk)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        try:
            writer.write_eof()
        except (AttributeError, OSError, RuntimeError):
            pass


async def make_handler(peer: TorPeer, socks_host: str, socks_port: int):
    async def handle(local_reader: asyncio.StreamReader, local_writer: asyncio.StreamWriter) -> None:
        remote_writer = None
        try:
            remote_reader, remote_writer = await open_tor_stream(
                socks_host, socks_port, peer.onion, peer.remote_port,
            )
            tasks = [
                asyncio.create_task(_pipe(local_reader, remote_writer)),
                asyncio.create_task(_pipe(remote_reader, local_writer)),
            ]
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            await asyncio.gather(*done, return_exceptions=True)
        except (OSError, asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            local_writer.close()
            if remote_writer is not None:
                remote_writer.close()
            try:
                await local_writer.wait_closed()
            except Exception:
                pass
            if remote_writer is not None:
                try:
                    await remote_writer.wait_closed()
                except Exception:
                    pass
    return handle


async def run(command: Sequence[str]) -> int:
    if not command:
        raise ValueError("IAO_EDGE_NODE_COMMAND_REQUIRED")
    peers = parse_peer_map(os.environ.get("IAO_TOR_BOOTSTRAP_PEERS", "[]"))
    socks_host = os.environ.get("IAO_TOR_SOCKS_HOST", "127.0.0.1")
    try:
        if not ipaddress.ip_address(socks_host).is_loopback:
            raise ValueError("IAO_TOR_SOCKS_HOST_MUST_BE_LOOPBACK")
    except ValueError as exc:
        if str(exc) == "IAO_TOR_SOCKS_HOST_MUST_BE_LOOPBACK":
            raise
        raise ValueError("IAO_TOR_SOCKS_HOST_MUST_BE_LOOPBACK") from exc
    socks_port = int(os.environ.get("IAO_TOR_SOCKS_PORT", "9050"))
    if not 1 <= socks_port <= 65535:
        raise ValueError("IAO_TOR_SOCKS_PORT_INVALID")
    # These are loopback-only bridge addresses; PeerID remains authenticated by libp2p.
    os.environ["IAO_BOOTSTRAP_PEERS"] = ",".join(
        f"/ip4/127.0.0.1/tcp/{p.local_port}/p2p/{p.peer_id}" for p in peers
    )
    servers = []
    try:
        for peer in peers:
            handler = await make_handler(peer, socks_host, socks_port)
            server = await asyncio.start_server(handler, "127.0.0.1", peer.local_port)
            servers.append(server)
        process = await asyncio.create_subprocess_exec(*command)
        return await process.wait()
    finally:
        for server in servers:
            server.close()
        await asyncio.gather(*(server.wait_closed() for server in servers))


def main() -> int:
    command = sys.argv[1:]
    if command and command[0] == "--":
        command = command[1:]
    return asyncio.run(run(command))


if __name__ == "__main__":
    raise SystemExit(main())
