"""Dynamic loopback bridges for libp2p dials to discovered onion peers.

The libp2p TCP transport dials a loopback address; this bridge carries the
stream through the local Tor SOCKS5 proxy to the signed v3 onion service.
"""
from __future__ import annotations

import asyncio
import threading
from typing import Any

from scripts.tor_peer_tunnel import TorPeer, make_handler


class OnionPeerTunnelManager:
    def __init__(self, socks_host: str, socks_port: int) -> None:
        self.socks_host = socks_host
        self.socks_port = socks_port
        self.loop = asyncio.new_event_loop()
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self._serve, name="iao-onion-tunnels", daemon=True)
        self.servers: dict[str, tuple[Any, int]] = {}
        self.thread.start()
        if not self.ready.wait(5):
            raise RuntimeError("ONION_TUNNEL_EVENT_LOOP_START_TIMEOUT")

    def _serve(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.call_soon(self.ready.set)
        self.loop.run_forever()
        self.loop.close()

    async def _start(self, peer_id: str, onion: str, remote_port: int) -> int:
        existing = self.servers.get(peer_id)
        if existing is not None:
            return existing[1]
        peer = TorPeer(onion=onion, peer_id=peer_id, local_port=0, remote_port=remote_port)
        handler = await make_handler(peer, self.socks_host, self.socks_port)
        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        sockets = server.sockets or []
        if not sockets:
            server.close()
            await server.wait_closed()
            raise RuntimeError("ONION_TUNNEL_LOCAL_SOCKET_MISSING")
        port = int(sockets[0].getsockname()[1])
        self.servers[peer_id] = (server, port)
        return port

    def add(self, peer_id: str, onion: str, remote_port: int = 4001) -> int:
        if not self.thread.is_alive():
            raise RuntimeError("ONION_TUNNEL_MANAGER_STOPPED")
        future = asyncio.run_coroutine_threadsafe(
            self._start(peer_id, onion, remote_port), self.loop,
        )
        return int(future.result(timeout=12))

    async def _close(self) -> None:
        for server, _port in self.servers.values():
            server.close()
        await asyncio.gather(
            *(server.wait_closed() for server, _port in self.servers.values()),
            return_exceptions=True,
        )
        self.servers.clear()

    def close(self) -> None:
        if not self.thread.is_alive():
            return
        future = asyncio.run_coroutine_threadsafe(self._close(), self.loop)
        future.result(timeout=8)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(timeout=5)
