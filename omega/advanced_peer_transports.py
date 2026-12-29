"""Native QUIC and WebRTC transports with strict TLS and signed peer identity.

Both adapters run their asyncio-based protocol libraries in a private event-loop
thread so the federation's Trio cycle remains isolated and non-blocking.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import json
import os
import threading
from dataclasses import dataclass
from functools import partial
from typing import Any
from urllib.parse import urlsplit

import trio

from omega.native_peer_transports import (
    MAX_FRAME_BYTES, _SignedAdapter, _ensure_public_peer_host,
    _json_bytes, _json_value,
)
from omega.universal_peer_interop import PeerTransportRegistry


class _AsyncioRunner:
    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        self.started = threading.Event()
        self.loop.call_soon_threadsafe(self.started.set)
        if not self.started.wait(5):
            raise TimeoutError("ASYNCIO_TRANSPORT_LOOP_START_TIMEOUT")

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()
        pending = asyncio.all_tasks(self.loop)
        for task in pending:
            task.cancel()
        if pending:
            self.loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        self.loop.close()

    async def call(self, coroutine, *, timeout: float = 15):
        future = asyncio.run_coroutine_threadsafe(coroutine, self.loop)
        return await trio.to_thread.run_sync(
            partial(future.result, timeout=timeout), abandon_on_cancel=True,
        )

    def close(self) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(timeout=3)


async def _write_frame(writer: Any, document: dict[str, Any]) -> None:
    payload = _json_bytes(document)
    writer.write(len(payload).to_bytes(4, "big") + payload)
    await writer.drain()


async def _read_frame(reader: Any) -> dict[str, Any]:
    header = await reader.readexactly(4)
    length = int.from_bytes(header, "big")
    if not 1 <= length <= MAX_FRAME_BYTES:
        raise ValueError("NATIVE_INTEROP_FRAME_SIZE_INVALID")
    return _json_value(await reader.readexactly(length))


@dataclass
class _QUICChannel:
    runner: _AsyncioRunner
    reader: Any
    writer: Any
    close_event: Any


class QUICPeerTransportAdapter(_SignedAdapter):
    """QUIC stream transport (aioquic), TLS certificate validation + signed identity."""

    transport_id = "quic"

    def supports(self, endpoint: dict[str, Any]) -> bool:
        return endpoint.get("transport") == "quic" and isinstance(endpoint.get("address"), str)

    async def connect(self, endpoint: dict[str, Any]) -> _QUICChannel:
        try:
            from aioquic.asyncio import connect
            from aioquic.quic.configuration import QuicConfiguration
        except ImportError as exc:
            raise RuntimeError("QUIC_OPTIONAL_DEPENDENCY_MISSING") from exc
        parsed = urlsplit(endpoint["address"])
        if parsed.scheme != "quic" or not parsed.hostname or not parsed.port:
            raise ValueError("QUIC_PEER_ENDPOINT_INVALID")
        await _ensure_public_peer_host(parsed.hostname, parsed.port)
        configuration = QuicConfiguration(
            is_client=True, alpn_protocols=["iao-peer-interop/1"],
        )
        configuration.server_name = endpoint.get("server_name") or parsed.hostname
        ca_file = endpoint.get("ca_file")
        if ca_file:
            configuration.load_verify_locations(cafile=ca_file)
        runner = _AsyncioRunner()
        ready = concurrent.futures.Future()
        closed = runner.loop.create_future()

        async def open_stream():
            try:
                async with connect(
                    parsed.hostname, parsed.port, configuration=configuration,
                ) as protocol:
                    reader, writer = await protocol.create_stream()
                    ready.set_result((reader, writer))
                    await closed
                    writer.close()
                    await writer.wait_closed()
            except Exception as exc:
                if not ready.done():
                    ready.set_exception(exc)
                raise

        asyncio.run_coroutine_threadsafe(open_stream(), runner.loop)
        try:
            reader, writer = await trio.to_thread.run_sync(
                partial(ready.result, timeout=min(
                    float(endpoint.get("timeout_seconds", 15)), 30.0,
                )), abandon_on_cancel=True,
            )
        except Exception:
            runner.close()
            raise
        return _QUICChannel(runner, reader, writer, closed)

    async def _send(self, channel: _QUICChannel, value: dict[str, Any]) -> None:
        await channel.runner.call(_write_frame(channel.writer, value))

    async def _receive(self, channel: _QUICChannel) -> dict[str, Any]:
        return await channel.runner.call(_read_frame(channel.reader))

    async def close(self, channel: _QUICChannel) -> None:
        if not channel.close_event.done():
            channel.runner.loop.call_soon_threadsafe(channel.close_event.set_result, None)
            await channel.runner.call(asyncio.sleep(0.05), timeout=1)
        channel.runner.close()


@dataclass
class _WebRTCChannel:
    runner: _AsyncioRunner
    peer_connection: Any
    data_channel: Any
    messages: Any


def _configured_webrtc_ice_servers() -> list[Any]:
    """Load optional local STUN/TURN servers without inventing a central relay."""
    raw = os.environ.get("IAO_WEBRTC_ICE_SERVERS_JSON", "[]")
    try:
        entries = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("WEBRTC_ICE_SERVER_CONFIG_INVALID") from exc
    if not isinstance(entries, list) or len(entries) > 8:
        raise ValueError("WEBRTC_ICE_SERVER_CONFIG_INVALID")
    try:
        from aiortc import RTCIceServer
    except ImportError as exc:
        raise RuntimeError("WEBRTC_OPTIONAL_DEPENDENCY_MISSING") from exc
    result = []
    for item in entries:
        if not isinstance(item, dict):
            raise ValueError("WEBRTC_ICE_SERVER_ENTRY_INVALID")
        urls = item.get("urls")
        if isinstance(urls, str):
            urls = [urls]
        if (not isinstance(urls, list) or not 1 <= len(urls) <= 4
                or any(not isinstance(url, str) or len(url) > 512
                       or not url.startswith(("stun:", "stuns:", "turn:", "turns:"))
                       for url in urls)):
            raise ValueError("WEBRTC_ICE_SERVER_URL_INVALID")
        username = item.get("username")
        credential = item.get("credential")
        uses_turn = any(url.startswith(("turn:", "turns:")) for url in urls)
        if uses_turn and (
            not isinstance(username, str) or not username or len(username) > 256
            or not isinstance(credential, str) or not credential or len(credential) > 512
        ):
            raise ValueError("WEBRTC_TURN_CREDENTIALS_REQUIRED")
        if not uses_turn and (username is not None or credential is not None):
            raise ValueError("WEBRTC_STUN_CREDENTIALS_UNEXPECTED")
        result.append(RTCIceServer(
            urls=urls, username=username, credential=credential,
        ))
    return result


class WebRTCPeerTransportAdapter(_SignedAdapter):
    """WebRTC DataChannel transport using an HTTPS SDP signaling endpoint.

    Signaling POST contract: JSON {sdp, type}; response JSON {sdp, type}.
    The data channel then carries the signed IAOGPT hello and manifest frames.
    """

    transport_id = "webrtc"

    def supports(self, endpoint: dict[str, Any]) -> bool:
        return (
            endpoint.get("transport") == "webrtc"
            and isinstance(endpoint.get("signaling_url"), str)
        )

    async def connect(self, endpoint: dict[str, Any]) -> _WebRTCChannel:
        try:
            import aiohttp
            from aiortc import RTCPeerConnection, RTCSessionDescription, RTCConfiguration
        except ImportError as exc:
            raise RuntimeError("WEBRTC_OPTIONAL_DEPENDENCY_MISSING") from exc
        url = urlsplit(endpoint["signaling_url"])
        if url.scheme not in {"https", "http"} or not url.hostname:
            raise ValueError("WEBRTC_SIGNALING_URL_INVALID")
        if url.scheme == "http" and url.hostname not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError("WEBRTC_INSECURE_REMOTE_SIGNALING_BLOCKED")
        await _ensure_public_peer_host(url.hostname, url.port or (443 if url.scheme == "https" else 80))
        runner = _AsyncioRunner()

        async def establish():
            ice_servers = _configured_webrtc_ice_servers()
            pc = RTCPeerConnection(
                configuration=RTCConfiguration(iceServers=ice_servers),
            )
            data_channel = pc.createDataChannel("iao-peer-interop", ordered=True)
            opened = asyncio.Event()
            messages = asyncio.Queue(maxsize=32)

            @data_channel.on("open")
            def on_open():
                opened.set()

            @data_channel.on("message")
            def on_message(message):
                if isinstance(message, str) and len(message.encode()) <= MAX_FRAME_BYTES:
                    try:
                        messages.put_nowait(message)
                    except asyncio.QueueFull:
                        pass

            offer = await pc.createOffer()
            await pc.setLocalDescription(offer)
            timeout = min(float(endpoint.get("timeout_seconds", 20)), 30.0)
            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=timeout),
            ) as session:
                async with session.post(
                    endpoint["signaling_url"],
                    json={"sdp": pc.localDescription.sdp,
                          "type": pc.localDescription.type},
                ) as response:
                    if response.status not in {200, 201, 202}:
                        raise ValueError(f"WEBRTC_SIGNALING_STATUS_{response.status}")
                    answer = await response.json()
            if not isinstance(answer, dict) or not isinstance(answer.get("sdp"), str):
                raise ValueError("WEBRTC_SIGNALING_ANSWER_INVALID")
            await pc.setRemoteDescription(RTCSessionDescription(
                sdp=answer["sdp"], type=answer.get("type", "answer"),
            ))
            await asyncio.wait_for(opened.wait(), timeout=timeout)
            return pc, data_channel, messages

        try:
            pc, data_channel, messages = await runner.call(
                establish(), timeout=min(
                    float(endpoint.get("timeout_seconds", 20)) + 5, 35,
                ),
            )
        except Exception:
            runner.close()
            raise
        return _WebRTCChannel(runner, pc, data_channel, messages)

    async def _send(self, channel: _WebRTCChannel, value: dict[str, Any]) -> None:
        payload = _json_bytes(value).decode("utf-8")
        async def send():
            if channel.data_channel.readyState != "open":
                raise ConnectionError("WEBRTC_DATA_CHANNEL_NOT_OPEN")
            channel.data_channel.send(payload)
        await channel.runner.call(send())

    async def _receive(self, channel: _WebRTCChannel) -> dict[str, Any]:
        async def receive():
            return await asyncio.wait_for(channel.messages.get(), timeout=15)
        return _json_value(await channel.runner.call(receive()))

    async def close(self, channel: _WebRTCChannel) -> None:
        async def close_pc():
            await channel.peer_connection.close()
        try:
            await channel.runner.call(close_pc(), timeout=5)
        finally:
            channel.runner.close()


def register_advanced_peer_transports(
    registry: PeerTransportRegistry,
    *,
    local_peer_id: str,
    signing_key: Any,
    format_registry: Any,
) -> None:
    common = {
        "local_peer_id": local_peer_id,
        "signing_key": signing_key,
        "format_registry": format_registry,
    }
    registry.register(QUICPeerTransportAdapter(**common), priority=50)
    registry.register(WebRTCPeerTransportAdapter(**common), priority=60)
    # Iroh is optional at import time; its Python FFI is loaded only on dial.
    from omega.iroh_peer_transport import register_iroh_peer_transport

    register_iroh_peer_transport(registry, **common)
