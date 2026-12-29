"""Iroh QUIC transport adapter for IAOGPT's universal peer registry.

Iroh endpoint identity authenticates the transport path. IAOGPT Ed25519
signatures authenticate the federation identity and capability negotiation.
Neither a reachable endpoint nor a successful hello grants BASIC membership.
"""
from __future__ import annotations

import asyncio
import json
import os
import secrets
import threading
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any

import trio

from omega.native_peer_transports import (
    MAX_FRAME_BYTES, _SignedAdapter, _json_bytes, _json_value,
)
from omega.universal_peer_interop import PeerTransportRegistry

IROH_ALPN = b"iaogpt/federation/1"
MAX_RELAY_URLS = 8


class _IrohAsyncioRunner:
    """Own the FFI's asyncio runtime outside the federation's Trio loop."""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self.started = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        self.loop.call_soon_threadsafe(self.started.set)
        if not self.started.wait(5):
            raise TimeoutError("IROH_ASYNCIO_LOOP_START_TIMEOUT")

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()
        pending = asyncio.all_tasks(self.loop)
        for task in pending:
            task.cancel()
        if pending:
            self.loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        self.loop.close()

    async def call(self, coroutine: Any, *, timeout: float = 20) -> Any:
        future = asyncio.run_coroutine_threadsafe(coroutine, self.loop)
        return await trio.to_thread.run_sync(
            partial(future.result, timeout=timeout), abandon_on_cancel=True,
        )

    def close(self) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(timeout=3)


def _identity_path(value: str | Path | None) -> Path:
    configured = value or os.environ.get("IAO_IROH_IDENTITY_PATH")
    if configured:
        return Path(configured).expanduser()
    return Path.home() / ".iaogpt" / "iroh" / "endpoint.key"


def _load_or_create_secret(path: Path) -> bytes:
    """Persist a per-runtime Iroh identity; never commit this key to the repo."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raw = path.read_bytes()
        if len(raw) != 32:
            raise ValueError("IROH_IDENTITY_KEY_LENGTH_INVALID")
        return raw
    raw = secrets.token_bytes(32)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
    except FileExistsError:
        raw = path.read_bytes()
        if len(raw) != 32:
            raise ValueError("IROH_IDENTITY_KEY_LENGTH_INVALID")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return raw


def _relay_urls(values: list[str] | tuple[str, ...] | None) -> list[str]:
    if values is None:
        raw = os.environ.get("IAO_IROH_RELAY_URLS_JSON", "[]")
        try:
            values = json.loads(raw)
        except (TypeError, ValueError) as exc:
            raise ValueError("IROH_RELAY_URLS_INVALID") from exc
    if not isinstance(values, (list, tuple)) or len(values) > MAX_RELAY_URLS:
        raise ValueError("IROH_RELAY_URLS_INVALID")
    result = []
    for value in values:
        if (not isinstance(value, str) or len(value) > 512
                or not value.startswith("https://")):
            raise ValueError("IROH_RELAY_URL_INVALID")
        if value not in result:
            result.append(value)
    return result


def _iroh_options(iroh: Any, secret: bytes, relays: list[str]) -> Any:
    relay_mode = (
        iroh.RelayMode.custom(iroh.RelayMap.from_urls(relays))
        if relays else iroh.RelayMode.disabled()
    )
    # No managed/default relay preset is silently enabled. Operators may
    # configure several independently operated relays or choose direct-only.
    return iroh.EndpointOptions(
        preset=iroh.preset_minimal(),
        alpns=[IROH_ALPN],
        relay_mode=relay_mode,
        secret_key=secret,
    )


@dataclass
class _IrohChannel:
    runner: _IrohAsyncioRunner
    endpoint: Any
    connection: Any
    local_peer_id: str
    remote_peer_id: str
    owns_endpoint: bool = True
    owns_runner: bool = True
    pending_stream: Any = None


class IrohPeerTransportAdapter(_SignedAdapter):
    """Dial an Iroh EndpointTicket and perform IAOGPT's signed negotiation."""

    transport_id = "iroh"

    def __init__(
        self, *, local_peer_id: str, signing_key: Any, format_registry: Any,
        identity_path: str | Path | None = None,
        relay_urls: list[str] | tuple[str, ...] | None = None,
    ) -> None:
        super().__init__(
            local_peer_id=local_peer_id,
            signing_key=signing_key,
            format_registry=format_registry,
        )
        self.identity_path = _identity_path(identity_path)
        self.relay_urls = _relay_urls(relay_urls)
        self.endpoint_provider: Any = None

    def supports(self, endpoint: dict[str, Any]) -> bool:
        address = endpoint.get("address")
        return (
            endpoint.get("transport") == "iroh"
            and isinstance(address, str)
            and address.startswith("endpoint")
            and len(address) <= 4096
        )

    async def connect(self, endpoint: dict[str, Any]) -> _IrohChannel:
        try:
            import iroh
        except ImportError as exc:
            raise RuntimeError("IROH_OPTIONAL_DEPENDENCY_MISSING") from exc
        ticket_text = endpoint.get("address")
        if not self.supports(endpoint):
            raise ValueError("IROH_ENDPOINT_TICKET_INVALID")
        provider = self.endpoint_provider
        if provider is not None and provider.endpoint is not None and provider.runner is not None:
            runner = provider.runner

            async def dial_shared():
                ticket = iroh.EndpointTicket.from_string(ticket_text)
                address = ticket.endpoint_addr()
                connection = await provider.endpoint.connect(address, IROH_ALPN)
                remote_endpoint_id = str(address.id())
                if str(connection.remote_id()) != remote_endpoint_id:
                    raise ValueError("IROH_REMOTE_ENDPOINT_ID_MISMATCH")
                return connection, remote_endpoint_id

            connection, remote_endpoint_id = await runner.call(dial_shared(), timeout=30)
            return _IrohChannel(
                runner=runner,
                endpoint=provider.endpoint,
                connection=connection,
                local_peer_id=str(provider.endpoint.id()),
                remote_peer_id=remote_endpoint_id,
                owns_endpoint=False,
                owns_runner=False,
            )

        runner = _IrohAsyncioRunner()

        async def dial():
            local = await iroh.Endpoint.bind(_iroh_options(
                iroh, _load_or_create_secret(self.identity_path), self.relay_urls,
            ))
            try:
                ticket = iroh.EndpointTicket.from_string(ticket_text)
                address = ticket.endpoint_addr()
                connection = await local.connect(address, IROH_ALPN)
                remote_endpoint_id = str(address.id())
                if str(connection.remote_id()) != remote_endpoint_id:
                    raise ValueError("IROH_REMOTE_ENDPOINT_ID_MISMATCH")
                return local, connection, remote_endpoint_id
            except Exception:
                await local.close()
                raise

        try:
            local, connection, remote_endpoint_id = await runner.call(dial(), timeout=30)
        except Exception:
            runner.close()
            raise
        return _IrohChannel(
            runner=runner,
            endpoint=local,
            connection=connection,
            local_peer_id=str(local.id()),
            remote_peer_id=remote_endpoint_id,
        )

    async def _send(self, channel: _IrohChannel, value: dict[str, Any]) -> None:
        payload = _json_bytes(value)

        async def send():
            stream = await channel.connection.open_bi()
            await stream.send().write_all(payload)
            await stream.send().finish()
            channel.pending_stream = stream

        await channel.runner.call(send(), timeout=20)

    async def _receive(self, channel: _IrohChannel) -> dict[str, Any]:
        async def receive():
            stream = channel.pending_stream
            if stream is None:
                raise ValueError("IROH_RESPONSE_STREAM_MISSING")
            channel.pending_stream = None
            raw = await stream.recv().read_to_end(MAX_FRAME_BYTES)
            return _json_value(raw)

        return await channel.runner.call(receive(), timeout=30)

    async def authenticate(
        self, channel: _IrohChannel, *, expected_peer_id: str | None,
        local_membership_consent: bool = False,
    ) -> dict[str, Any]:
        from omega.libp2p_federation import _hello, _verify_document

        if not isinstance(expected_peer_id, str) or not expected_peer_id:
            raise ValueError("IROH_EXPECTED_IAOGPT_NODE_ID_REQUIRED")
        if str(channel.connection.remote_id()) != channel.remote_peer_id:
            raise ValueError("IROH_REMOTE_ENDPOINT_ID_MISMATCH")
        nonce = secrets.token_hex(32)
        await self._send(channel, _hello(
            self.signing_key, channel.local_peer_id, ["interop.negotiate"],
            nonce, consent=local_membership_consent,
        ))
        remote = await self._receive(channel)
        identity = _verify_document(
            remote, expected_challenge=nonce, require_consent=False,
        )
        if identity.get("node_id") != expected_peer_id:
            raise ValueError("IROH_IAOGPT_IDENTITY_MISMATCH")
        if identity.get("libp2p_peer_id") != channel.remote_peer_id:
            raise ValueError("IROH_ENDPOINT_IDENTITY_BINDING_MISMATCH")
        return {
            "authenticated": True,
            "key_binding_verified": True,
            "peer_id": expected_peer_id,
            "public_key": identity["public_key"],
            "identity": identity,
            "handshake_consent_verified": identity.get("consent") is True,
            "federation_consent_verified": False,
        }

    async def exchange(self, channel: _IrohChannel, message: dict[str, Any]) -> dict[str, Any]:
        from omega.interoperability import (
            _signed_manifest, _verify_signed_manifest,
            build_capability_manifest, negotiate_capabilities,
        )

        identity = message.get("_authenticated_identity")
        if not isinstance(identity, dict):
            raise ValueError("PEER_AUTHENTICATED_IDENTITY_MISSING")
        remote_peer_id = channel.remote_peer_id
        if identity.get("peer_id") != identity.get("identity", {}).get("node_id"):
            raise ValueError("IROH_IAOGPT_IDENTITY_BINDING_MISSING")
        local_manifest = build_capability_manifest(self.format_registry)
        await self._send(channel, _signed_manifest(
            self.signing_key,
            sender_peer_id=channel.local_peer_id,
            recipient_peer_id=remote_peer_id,
            manifest=local_manifest,
        ))
        response = await self._receive(channel)
        remote_manifest = _verify_signed_manifest(
            response, identity["public_key"],
            expected_sender=remote_peer_id,
            expected_recipient=channel.local_peer_id,
            expected_manifest_schema="IAOGPT_INTEROP_NEGOTIATION_V1",
        )
        agreed = negotiate_capabilities(local_manifest, remote_manifest.get("local", {}))
        if agreed != remote_manifest.get("agreed"):
            raise ValueError("INTEROP_NEGOTIATION_RESULT_MISMATCH")
        return {
            "type": "iaogpt.interop.negotiated",
            "agreed": agreed,
            "remote_manifest": remote_manifest.get("local", {}),
        }

    async def close(self, channel: _IrohChannel) -> None:
        async def close():
            channel.connection.close(0, b"iaogpt transport complete")
            if channel.owns_endpoint:
                await channel.endpoint.close()
        try:
            await channel.runner.call(close(), timeout=5)
        finally:
            if channel.owns_runner:
                channel.runner.close()


class IrohPeerListener:
    """Inbound Iroh endpoint serving signed IAOGPT hello/manifest exchanges.

    This listener authenticates transport identity and negotiates capabilities.
    It deliberately does not admit members or grant application capabilities.
    """

    def __init__(
        self, *, signing_key: Any, format_registry: Any,
        identity_path: str | Path | None = None,
        relay_urls: list[str] | tuple[str, ...] | None = None,
        local_handshake_consent: bool = False,
    ) -> None:
        self.signing_key = signing_key
        self.format_registry = format_registry
        self.identity_path = _identity_path(identity_path)
        self.relay_urls = _relay_urls(relay_urls)
        self.local_handshake_consent = local_handshake_consent is True
        self.runner: _IrohAsyncioRunner | None = None
        self.endpoint: Any = None
        self.peer_id: str | None = None
        self.endpoint_id: str | None = None
        self.ticket: str | None = None
        self._closed = False

    async def start(self) -> str:
        try:
            import iroh
        except ImportError as exc:
            raise RuntimeError("IROH_OPTIONAL_DEPENDENCY_MISSING") from exc
        self.runner = _IrohAsyncioRunner()

        async def bind():
            self.endpoint = await iroh.Endpoint.bind(_iroh_options(
                iroh, _load_or_create_secret(self.identity_path), self.relay_urls,
            ))
            from omega.libp2p_federation import _node_identity

            self.endpoint_id = str(self.endpoint.id())
            self.peer_id = _node_identity(self.signing_key)[0]
            self.ticket = str(iroh.EndpointTicket.from_addr(self.endpoint.addr()))
            asyncio.create_task(self._accept_loop())
            return self.ticket

        try:
            return await self.runner.call(bind(), timeout=30)
        except Exception:
            self.runner.close()
            self.runner = None
            raise

    async def _accept_loop(self) -> None:
        while not self._closed:
            incoming = await self.endpoint.accept_next()
            if incoming is None:
                return
            accepting = await incoming.accept()
            connection = await accepting.connect()
            asyncio.create_task(self._serve_connection(connection))

    async def _serve_connection(self, connection: Any) -> None:
        from omega.interoperability import (
            _signed_manifest, _verify_signed_manifest,
            build_capability_manifest, negotiate_capabilities,
        )
        from omega.libp2p_federation import _hello, _verify_document

        remote_id = str(connection.remote_id())
        remote_identity: dict[str, Any] | None = None
        try:
            while not self._closed:
                stream = await connection.accept_bi()
                if stream is None:
                    return
                raw = await stream.recv().read_to_end(MAX_FRAME_BYTES)
                request = _json_value(raw)
                if request.get("protocol") == "iaogpt-federation":
                    remote_identity = _verify_document(
                        request, expected_peer_id=remote_id, require_consent=False,
                    )
                    response = _hello(
                        self.signing_key, str(self.endpoint.id()),
                        ["interop.negotiate"], secrets.token_hex(32),
                        challenge=request["nonce"],
                        consent=self.local_handshake_consent,
                    )
                elif request.get("type") == "iaogpt.interop.manifest":
                    if remote_identity is None:
                        raise ValueError("IROH_SIGNED_HELLO_REQUIRED")
                    remote_manifest = _verify_signed_manifest(
                        request, remote_identity["public_key"],
                        expected_sender=remote_id,
                        expected_recipient=str(self.endpoint.id()),
                    )
                    local_manifest = build_capability_manifest(self.format_registry)
                    agreed = negotiate_capabilities(local_manifest, remote_manifest)
                    response = _signed_manifest(
                        self.signing_key,
                        sender_peer_id=str(self.endpoint.id()),
                        recipient_peer_id=remote_id,
                        manifest={
                            "schema": "IAOGPT_INTEROP_NEGOTIATION_V1",
                            "local": local_manifest,
                            "remote": remote_manifest,
                            "agreed": agreed,
                        },
                    )
                else:
                    raise ValueError("IROH_INTEROP_MESSAGE_TYPE_UNSUPPORTED")
                await stream.send().write_all(_json_bytes(response))
                await stream.send().finish()
        except Exception:
            connection.close(1, b"iaogpt interop rejected")

    async def close(self) -> None:
        self._closed = True
        if self.runner is None or self.endpoint is None:
            if self.runner is not None:
                self.runner.close()
            self.runner = None
            return

        async def close_endpoint():
            await self.endpoint.close()

        try:
            await self.runner.call(close_endpoint(), timeout=5)
        finally:
            self.runner.close()
            self.runner = None
            self.endpoint = None


def register_iroh_peer_transport(
    registry: PeerTransportRegistry, *, local_peer_id: str,
    signing_key: Any, format_registry: Any,
    identity_path: str | Path | None = None,
    relay_urls: list[str] | tuple[str, ...] | None = None,
) -> IrohPeerTransportAdapter:
    adapter = IrohPeerTransportAdapter(
        local_peer_id=local_peer_id,
        signing_key=signing_key,
        format_registry=format_registry,
        identity_path=identity_path,
        relay_urls=relay_urls,
    )
    registry.register(adapter, priority=40)
    return adapter
