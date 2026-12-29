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
import time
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
            nonce, consent=local_membership_consent, transport_id="iroh",
        ))
        remote = await self._receive(channel)
        identity = _verify_document(
            remote, expected_peer_id=channel.remote_peer_id,
            expected_transport_id="iroh", expected_challenge=nonce,
            require_consent=False,
        )
        if identity.get("node_id") != expected_peer_id:
            raise ValueError("IROH_IAOGPT_IDENTITY_MISMATCH")
        if identity.get("transport_peer_id") != channel.remote_peer_id:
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

    async def establish_bilateral_admission(
        self, channel: _IrohChannel, *, expected_node_id: str,
        ledger: Any, capabilities: list[str] | None = None,
        consent: bool = False, basic_auto_admit: bool = False,
    ) -> dict[str, Any]:
        """Persist bilateral BASIC consent over this Iroh connection."""
        from omega.libp2p_federation import _canonical, _node_identity
        from omega.sovereign_libp2p_transport import (
            MESSAGE_CAPABILITY, _assert_identity, _public_hex,
            authorize_consent_offer,
        )
        from omega.sovereign_peer_cycle import (
            create_consent_acceptance, create_consent_offer,
            verify_bilateral_consent,
        )
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        if consent is not True and basic_auto_admit is not True:
            raise ValueError("SOVEREIGN_LOCAL_CONSENT_REQUIRED")
        admission_capabilities = list(capabilities or []) if consent is True else []
        remote_auth = await self.authenticate(
            channel,
            expected_peer_id=expected_node_id,
            local_membership_consent=True,
        )
        remote = remote_auth["identity"]
        if remote.get("consent") is not True:
            raise ValueError("SOVEREIGN_REMOTE_CONSENT_REQUIRED")
        local_peer = _node_identity(self.signing_key)[0]
        remote_peer = remote["node_id"]
        offer = create_consent_offer(
            self.signing_key,
            sender_peer_id=local_peer,
            recipient_peer_id=remote_peer,
            capabilities=sorted(set([MESSAGE_CAPABILITY, *admission_capabilities])),
        )
        await self._send(channel, {"type": "sovereign.admission.offer", "offer": offer})
        response = await self._receive(channel)
        if response.get("type") != "sovereign.admission.response":
            raise ValueError(str(response.get("code", "SOVEREIGN_ADMISSION_REJECTED")))
        remote_offer = response.get("offer")
        remote_acceptance = response.get("acceptance")
        _assert_identity(offer, local_peer, _public_hex(self.signing_key))
        negotiated_remote = authorize_consent_offer(
            remote_offer,
            expected_recipient_peer_id=local_peer,
            local_capabilities=admission_capabilities,
        )
        _assert_identity(remote_offer, remote_peer, remote["public_key"])
        if remote_offer.get("recipient_peer_id") != local_peer:
            raise ValueError("SOVEREIGN_REMOTE_OFFER_RECIPIENT_INVALID")
        if (not isinstance(remote_acceptance, dict)
                or remote_acceptance.get("responder_public_key") != remote["public_key"]):
            raise ValueError("SOVEREIGN_ACCEPTANCE_TRANSPORT_KEY_MISMATCH")
        acceptance = create_consent_acceptance(
            self.signing_key,
            remote_offer,
            responder_peer_id=local_peer,
            accepted_capabilities=negotiated_remote["accepted_capabilities"],
        )
        verified = verify_bilateral_consent(
            offer, remote_acceptance,
            initiator_peer_id=local_peer, responder_peer_id=remote_peer,
        )
        transport_binding = remote_auth["identity"].get("transport_binding")
        if not isinstance(transport_binding, dict):
            raise ValueError("IROH_SIGNED_TRANSPORT_BINDING_REQUIRED")
        from omega.transport_identity_binding import create_transport_identity_binding

        ledger.bind_transport_identity(transport_binding)
        ledger.bind_transport_identity(create_transport_identity_binding(
            self.signing_key, transport_id="iroh",
            transport_peer_id=channel.local_peer_id,
        ))
        ledger.admit(
            offer, remote_acceptance,
            local_peer_id=local_peer, remote_peer_id=remote_peer,
        )
        ledger.admit_remote_offer(
            remote_offer, acceptance,
            local_peer_id=local_peer, remote_peer_id=remote_peer,
        )
        await self._send(channel, {
            "type": "sovereign.admission.acceptance",
            "acceptance": acceptance,
        })
        receipt = await self._receive(channel)
        body = {key: value for key, value in receipt.items() if key != "signature"}
        if (
            receipt.get("type") != "sovereign.admission.receipt"
            or body.get("local_peer_id") != remote_peer
            or body.get("remote_peer_id") != local_peer
            or body.get("status") != "ADMITTED_SCOPED"
            or not isinstance(body.get("timestamp"), int)
            or abs(time.time() - body["timestamp"]) > 180
            or not isinstance(body.get("nonce"), str)
            or len(body["nonce"]) != 64
        ):
            raise ValueError("SOVEREIGN_ADMISSION_RECEIPT_INVALID")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(remote["public_key"])).verify(
            bytes.fromhex(receipt["signature"]),
            b"IAOGPT_SOVEREIGN_ADMISSION_RECEIPT_V1\\x00" + _canonical(body),
        )
        ledger.record_verified_receipt(
            receipt, peer_id=remote_peer, local_peer_id=local_peer,
        )
        remote["remote_capabilities_accepted"] = negotiated_remote["accepted_capabilities"]
        remote["local_capabilities_accepted_by_remote"] = verified["acceptance"]["accepted_capabilities"]
        return remote

    async def send_signed_application_message(
        self, channel: _IrohChannel, *, remote_identity: dict[str, Any],
        ledger: Any, sequence: int, capability: str, payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Send one capability-gated Ed25519 message and verify its signed receipt."""
        from omega.libp2p_federation import _canonical, _node_identity
        from omega.sovereign_peer_cycle import sign_application_message
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        remote_peer = remote_identity["node_id"]
        local_peer = _node_identity(self.signing_key)[0]
        ledger.require_peer_granted(
            remote_peer, capability,
            expected_public_key=remote_identity["public_key"],
        )
        message = sign_application_message(
            self.signing_key,
            sender_peer_id=local_peer,
            recipient_peer_id=remote_peer,
            sequence=sequence,
            capability=capability,
            payload=payload,
        )
        await self._send(channel, {
            "type": "sovereign.application.message",
            "message": message,
        })
        receipt = await self._receive(channel)
        body = {key: value for key, value in receipt.items() if key != "signature"}
        if (
            receipt.get("type") != "sovereign.application.receipt"
            or body.get("message_id") != message["message_id"]
            or body.get("sender_peer_id") != local_peer
            or body.get("recipient_peer_id") != remote_peer
            or body.get("payload_sha256") != message["payload_sha256"]
            or not isinstance(body.get("received_at"), int)
            or abs(time.time() - body["received_at"]) > 180
        ):
            raise ValueError("SOVEREIGN_MESSAGE_RECEIPT_INVALID")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(remote_identity["public_key"])).verify(
            bytes.fromhex(receipt["signature"]),
            b"IAOGPT_SOVEREIGN_MESSAGE_RECEIPT_V1\\x00" + _canonical(body),
        )
        return {
            "peer_id": remote_peer,
            "message_id": message["message_id"],
            "status": "SIGNED_RECEIPT_VERIFIED",
            "receipt": body,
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
    """Inbound Iroh endpoint for signed negotiation, BASIC admission and messages.

    Membership is recorded only after bilateral signed offers/acceptances. The
    default policy grants only the BASIC federation.message capability.
    """

    def __init__(
        self, *, signing_key: Any, format_registry: Any,
        identity_path: str | Path | None = None,
        relay_urls: list[str] | tuple[str, ...] | None = None,
        local_handshake_consent: bool = False,
        ledger: Any | None = None,
        capabilities: list[str] | None = None,
        consent: bool = False,
        basic_auto_admit: bool = False,
    ) -> None:
        self.signing_key = signing_key
        self.format_registry = format_registry
        self.identity_path = _identity_path(identity_path)
        self.relay_urls = _relay_urls(relay_urls)
        self.local_handshake_consent = local_handshake_consent is True
        self.ledger = ledger
        self.capabilities = list(capabilities or [])
        self.consent = consent is True
        self.basic_auto_admit = basic_auto_admit is True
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
        from omega.libp2p_federation import _canonical, _hello, _verify_document
        from omega.sovereign_libp2p_transport import (
            MESSAGE_CAPABILITY, _assert_identity, _public_hex,
            authorize_consent_offer,
        )
        from omega.sovereign_peer_cycle import (
            create_consent_acceptance, create_consent_offer,
            verify_bilateral_consent,
        )

        remote_endpoint_id = str(connection.remote_id())
        local_endpoint_id = str(self.endpoint.id())
        local_peer = self.peer_id
        remote_identity: dict[str, Any] | None = None
        remote_offer: dict[str, Any] | None = None
        own_offer: dict[str, Any] | None = None
        try:
            while not self._closed:
                stream = await connection.accept_bi()
                if stream is None:
                    return
                raw = await stream.recv().read_to_end(MAX_FRAME_BYTES)
                request = _json_value(raw)
                if request.get("protocol") == "iaogpt-federation":
                    remote_identity = _verify_document(
                        request, expected_peer_id=remote_endpoint_id,
                        expected_transport_id="iroh", require_consent=False,
                    )
                    response = _hello(
                        self.signing_key, local_endpoint_id,
                        ["interop.negotiate", MESSAGE_CAPABILITY],
                        secrets.token_hex(32),
                        challenge=request["nonce"],
                        consent=(
                            self.local_handshake_consent
                            or self.consent or self.basic_auto_admit
                        ),
                        transport_id="iroh",
                    )
                elif request.get("type") == "iaogpt.interop.manifest":
                    if remote_identity is None:
                        raise ValueError("IROH_SIGNED_HELLO_REQUIRED")
                    remote_manifest = _verify_signed_manifest(
                        request, remote_identity["public_key"],
                        expected_sender=remote_endpoint_id,
                        expected_recipient=local_endpoint_id,
                    )
                    local_manifest = build_capability_manifest(self.format_registry)
                    agreed = negotiate_capabilities(local_manifest, remote_manifest)
                    response = _signed_manifest(
                        self.signing_key,
                        sender_peer_id=local_endpoint_id,
                        recipient_peer_id=remote_endpoint_id,
                        manifest={
                            "schema": "IAOGPT_INTEROP_NEGOTIATION_V1",
                            "local": local_manifest,
                            "remote": remote_manifest,
                            "agreed": agreed,
                        },
                    )
                elif request.get("type") == "sovereign.admission.offer":
                    if remote_identity is None:
                        raise ValueError("IROH_SIGNED_HELLO_REQUIRED")
                    if self.ledger is None or not (self.consent or self.basic_auto_admit):
                        response = {
                            "type": "error",
                            "code": "SOVEREIGN_LOCAL_CONSENT_DISABLED",
                        }
                    else:
                        remote_offer = request.get("offer")
                        remote_peer = remote_identity["node_id"]
                        _assert_identity(remote_offer, remote_peer, remote_identity["public_key"])
                        if remote_offer.get("recipient_peer_id") != local_peer:
                            raise ValueError("SOVEREIGN_OFFER_RECIPIENT_INVALID")
                        admission_capabilities = self.capabilities if self.consent else []
                        negotiated_remote = authorize_consent_offer(
                            remote_offer,
                            expected_recipient_peer_id=local_peer,
                            local_capabilities=admission_capabilities,
                        )
                        acceptance = create_consent_acceptance(
                            self.signing_key,
                            remote_offer,
                            responder_peer_id=local_peer,
                            accepted_capabilities=negotiated_remote["accepted_capabilities"],
                        )
                        own_offer = create_consent_offer(
                            self.signing_key,
                            sender_peer_id=local_peer,
                            recipient_peer_id=remote_peer,
                            capabilities=sorted(set([MESSAGE_CAPABILITY, *admission_capabilities])),
                        )
                        response = {
                            "type": "sovereign.admission.response",
                            "acceptance": acceptance,
                            "offer": own_offer,
                        }
                elif request.get("type") == "sovereign.admission.acceptance":
                    if (
                        self.ledger is None or remote_identity is None
                        or remote_offer is None or own_offer is None
                    ):
                        raise ValueError("SOVEREIGN_ADMISSION_STATE_MISSING")
                    remote_peer = remote_identity["node_id"]
                    remote_acceptance = request.get("acceptance")
                    _assert_identity(own_offer, local_peer, _public_hex(self.signing_key))
                    if (
                        not isinstance(remote_acceptance, dict)
                        or remote_acceptance.get("responder_public_key") != remote_identity["public_key"]
                    ):
                        raise ValueError("SOVEREIGN_ACCEPTANCE_TRANSPORT_KEY_MISMATCH")
                    verify_bilateral_consent(
                        own_offer, remote_acceptance,
                        initiator_peer_id=local_peer, responder_peer_id=remote_peer,
                    )
                    transport_binding = remote_identity.get("transport_binding")
                    if not isinstance(transport_binding, dict):
                        raise ValueError("IROH_SIGNED_TRANSPORT_BINDING_REQUIRED")
                    from omega.transport_identity_binding import create_transport_identity_binding

                    self.ledger.bind_transport_identity(transport_binding)
                    self.ledger.bind_transport_identity(create_transport_identity_binding(
                        self.signing_key, transport_id="iroh",
                        transport_peer_id=local_endpoint_id,
                    ))
                    acceptance = create_consent_acceptance(
                        self.signing_key,
                        remote_offer,
                        responder_peer_id=local_peer,
                        accepted_capabilities=authorize_consent_offer(
                            remote_offer,
                            expected_recipient_peer_id=local_peer,
                            local_capabilities=self.capabilities if self.consent else [],
                        )["accepted_capabilities"],
                    )
                    self.ledger.admit(
                        own_offer, remote_acceptance,
                        local_peer_id=local_peer, remote_peer_id=remote_peer,
                    )
                    self.ledger.admit_remote_offer(
                        remote_offer, acceptance,
                        local_peer_id=local_peer, remote_peer_id=remote_peer,
                    )
                    body = {
                        "type": "sovereign.admission.receipt",
                        "local_peer_id": local_peer,
                        "remote_peer_id": remote_peer,
                        "status": "ADMITTED_SCOPED",
                        "timestamp": int(time.time()),
                        "nonce": secrets.token_hex(32),
                    }
                    response = {
                        **body,
                        "signature": self.signing_key.sign(
                            b"IAOGPT_SOVEREIGN_ADMISSION_RECEIPT_V1\\x00" + _canonical(body)
                        ).hex(),
                    }
                elif request.get("type") == "sovereign.application.message":
                    if self.ledger is None or remote_identity is None:
                        raise ValueError("SOVEREIGN_LEDGER_OR_IDENTITY_UNAVAILABLE")
                    message_document = request.get("message")
                    if (
                        not isinstance(message_document, dict)
                        or message_document.get("sender_peer_id") != remote_identity["node_id"]
                        or message_document.get("sender_public_key") != remote_identity["public_key"]
                    ):
                        raise ValueError("SOVEREIGN_MESSAGE_TRANSPORT_BINDING_INVALID")
                    verified = self.ledger.verify_message(
                        message_document, local_peer_id=local_peer,
                    )
                    body = {
                        "type": "sovereign.application.receipt",
                        "message_id": verified["message_id"],
                        "sender_peer_id": verified["sender_peer_id"],
                        "recipient_peer_id": local_peer,
                        "payload_sha256": verified["payload_sha256"],
                        "received_at": int(time.time()),
                        "nonce": secrets.token_hex(32),
                    }
                    response = {
                        **body,
                        "signature": self.signing_key.sign(
                            b"IAOGPT_SOVEREIGN_MESSAGE_RECEIPT_V1\\x00" + _canonical(body)
                        ).hex(),
                    }
                else:
                    raise ValueError("IROH_INTEROP_MESSAGE_TYPE_UNSUPPORTED")
                await stream.send().write_all(_json_bytes(response))
                await stream.send().finish()
                if response.get("type") == "error":
                    return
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



async def send_iroh_signed_application_message(
    adapter: IrohPeerTransportAdapter, peer: dict[str, Any], *,
    ledger: Any, sequence: int, capability: str, payload: dict[str, Any],
    consent: bool = False, basic_auto_admit: bool = False,
    capabilities: list[str] | None = None,
) -> dict[str, Any]:
    """Discover, mutually admit BASIC, and exchange one signed Iroh message."""
    endpoints = peer.get("endpoints", [])
    endpoint = next(
        (item for item in endpoints if isinstance(item, dict)
         and item.get("transport") == "iroh"),
        None,
    )
    if endpoint is None:
        raise ValueError("IROH_PEER_ENDPOINT_NOT_ADVERTISED")
    expected_node_id = peer.get("peer_id")
    if not isinstance(expected_node_id, str) or not expected_node_id:
        raise ValueError("IROH_EXPECTED_IAOGPT_NODE_ID_REQUIRED")
    channel = await adapter.connect(endpoint)
    try:
        remote_identity = await adapter.establish_bilateral_admission(
            channel,
            expected_node_id=expected_node_id,
            ledger=ledger,
            capabilities=capabilities or [],
            consent=consent,
            basic_auto_admit=basic_auto_admit,
        )
        result = await adapter.send_signed_application_message(
            channel,
            remote_identity=remote_identity,
            ledger=ledger,
            sequence=sequence,
            capability=capability,
            payload=payload,
        )
        from omega.libp2p_federation import _node_identity

        result["local_peer_id"] = _node_identity(adapter.signing_key)[0]
        result["remote_peer_id"] = remote_identity["node_id"]
        result["local_endpoint_id"] = channel.local_peer_id
        result["remote_endpoint_id"] = channel.remote_peer_id
        result["admission_status"] = "ADMITTED_SCOPED"
        result["membership_tier"] = (
            "SCOPED" if set(capabilities or []) - {"federation.message"} else "BASIC"
        )
        return result
    finally:
        await adapter.close(channel)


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
