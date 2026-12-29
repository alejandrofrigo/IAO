"""Universal peer transport adapter contract and failure-isolated dialer.

This is an extensible local adapter framework, not a claim that every network
protocol is already implemented. Only locally installed, reviewed adapters run.
Remote endpoints never supply executable adapter code.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

import trio

MAX_ENDPOINTS = 64
MAX_ADAPTERS = 64
MAX_ATTEMPTS = 32
MAX_TIMEOUT_SECONDS = 30


@runtime_checkable
class PeerTransportAdapter(Protocol):
    """Native-protocol adapter implemented and installed locally."""

    transport_id: str

    def supports(self, endpoint: dict[str, Any]) -> bool: ...

    async def connect(self, endpoint: dict[str, Any]) -> Any: ...

    async def authenticate(
        self, channel: Any, *, expected_peer_id: str | None,
        local_membership_consent: bool = False,
    ) -> dict[str, Any]: ...

    async def exchange(self, channel: Any, message: dict[str, Any]) -> dict[str, Any]: ...

    async def close(self, channel: Any) -> None: ...


@dataclass(frozen=True)
class AdapterRegistration:
    transport_id: str
    adapter: PeerTransportAdapter
    priority: int


class PeerTransportRegistry:
    """Registry for local native-protocol adapters; no remote code loading."""

    def __init__(self) -> None:
        self._adapters: dict[str, AdapterRegistration] = {}

    def register(
        self, adapter: PeerTransportAdapter, *, priority: int = 100
    ) -> None:
        transport_id = getattr(adapter, "transport_id", None)
        required = ("supports", "connect", "authenticate", "exchange", "close")
        if (
            not isinstance(transport_id, str)
            or not transport_id
            or len(transport_id) > 128
            or any(not callable(getattr(adapter, name, None)) for name in required)
            or not isinstance(priority, int)
            or isinstance(priority, bool)
            or not 0 <= priority <= 10000
        ):
            raise ValueError("PEER_TRANSPORT_ADAPTER_INVALID")
        self._adapters[transport_id] = AdapterRegistration(
            transport_id, adapter, priority
        )
        if len(self._adapters) > MAX_ADAPTERS:
            del self._adapters[transport_id]
            raise ValueError("PEER_TRANSPORT_ADAPTER_LIMIT")

    def adapters_for(self, endpoint: dict[str, Any]) -> tuple[AdapterRegistration, ...]:
        matches = [
            item for item in self._adapters.values()
            if item.adapter.supports(endpoint)
        ]
        return tuple(sorted(matches, key=lambda item: (item.priority, item.transport_id)))

    def adapter_for(self, transport_id: str) -> Any | None:
        """Return one registered adapter without exposing registry internals."""
        registration = self._adapters.get(transport_id)
        return registration.adapter if registration is not None else None

    @property
    def transport_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._adapters))


def _validate_endpoints(endpoints: Any) -> list[dict[str, Any]]:
    if not isinstance(endpoints, (list, tuple)) or len(endpoints) > MAX_ENDPOINTS:
        raise ValueError("PEER_ENDPOINT_LIST_INVALID")
    result = []
    for endpoint in endpoints:
        if not isinstance(endpoint, dict):
            raise ValueError("PEER_ENDPOINT_INVALID")
        transport = endpoint.get("transport")
        address = endpoint.get("address")
        signaling_url = endpoint.get("signaling_url")
        endpoint_address = address if isinstance(address, str) else signaling_url
        max_address_length = 4096 if transport == "iroh" else 2048
        if (
            not isinstance(transport, str) or not transport or len(transport) > 128
            or not isinstance(endpoint_address, str) or not endpoint_address
            or len(endpoint_address) > max_address_length
            or (transport == "webrtc" and not isinstance(signaling_url, str))
            or (transport != "webrtc" and not isinstance(address, str))
        ):
            raise ValueError("PEER_ENDPOINT_INVALID")
        result.append(dict(endpoint))
    return result


async def communicate_with_peer(
    peer: dict[str, Any],
    *,
    registry: PeerTransportRegistry,
    message: dict[str, Any],
    local_consent: bool = False,
    max_attempts: int = 16,
    timeout_seconds: int = 10,
    attempt_all_transports: bool = False,
) -> dict[str, Any]:
    """Try applicable installed adapters; optionally verify every transport.

    The initial exchange must be a non-sensitive protocol hello/negotiation.
    Application operations require their own capability consent. Success here
    proves one real authenticated exchange, not federation membership.
    """
    if not isinstance(peer, dict):
        raise ValueError("PEER_DESCRIPTOR_INVALID")
    peer_id = peer.get("peer_id")
    if peer_id is not None and (not isinstance(peer_id, str) or len(peer_id) > 256):
        raise ValueError("PEER_ID_INVALID")
    endpoints = _validate_endpoints(peer.get("endpoints", []))
    if not isinstance(message, dict):
        raise ValueError("PEER_HELLO_INVALID")
    if not isinstance(local_consent, bool):
        raise ValueError("PEER_LOCAL_CONSENT_INVALID")
    if not local_consent and message.get("type") not in {
        "interop.hello", "peer.hello", "federation.hello",
    }:
        return {
            "status": "MEMBERSHIP_CONSENT_REQUIRED_FOR_APPLICATION_OPERATION",
            "attempted": 0,
            "authenticated": False,
            "application_message_sent": False,
            "member": False,
            "local_membership_consent": False,
            "negotiation_allowed_without_membership_consent": True,
            "results": [],
        }
    if (
        not isinstance(max_attempts, int) or isinstance(max_attempts, bool)
        or not 1 <= max_attempts <= MAX_ATTEMPTS
        or not isinstance(timeout_seconds, int) or isinstance(timeout_seconds, bool)
        or not 1 <= timeout_seconds <= MAX_TIMEOUT_SECONDS
    ):
        raise ValueError("PEER_COMMUNICATION_LIMIT_INVALID")

    if not isinstance(attempt_all_transports, bool):
        raise ValueError("PEER_ATTEMPT_ALL_TRANSPORTS_INVALID")

    attempts = []
    first_success = None
    for endpoint in endpoints:
        for registration in registry.adapters_for(endpoint):
            if len(attempts) >= max_attempts:
                break
            channel = None
            try:
                with trio.fail_after(timeout_seconds):
                    try:
                        channel = await registration.adapter.connect(endpoint)
                        identity = await registration.adapter.authenticate(
                            channel, expected_peer_id=peer_id,
                            local_membership_consent=local_consent,
                        )
                        if (
                            not isinstance(identity, dict)
                            or identity.get("authenticated") is not True
                            or not isinstance(identity.get("peer_id"), str)
                            or identity.get("key_binding_verified") is not True
                            or (peer_id is not None and identity["peer_id"] != peer_id)
                        ):
                            raise ValueError("PEER_IDENTITY_NOT_AUTHENTICATED")
                        response = await registration.adapter.exchange(
                            channel, {**message, "_authenticated_identity": identity}
                        )
                        if not isinstance(response, dict):
                            raise ValueError("PEER_PROTOCOL_RESPONSE_INVALID")
                    finally:
                        if channel is not None:
                            try:
                                # Some Trio transports (notably WebSocket) own
                                # cancel scopes from connect(); close them in the
                                # same outer scope and shield cleanup from timeout
                                # cancellation so Trio's scope stack stays valid.
                                with trio.CancelScope(shield=True):
                                    await registration.adapter.close(channel)
                            except Exception:
                                pass
                            channel = None
                attempts.append({
                    "transport": registration.transport_id,
                    "endpoint": endpoint.get("address") or endpoint.get("signaling_url"),
                    "status": "AUTHENTICATED_EXCHANGE_VERIFIED",
                })
                from omega.peer_accreditation import evaluate_peer_accreditation

                accreditation = evaluate_peer_accreditation({
                    "discovered": True,
                    "reachable": True,
                    "transport_authenticated": True,
                    "identity_key_binding_verified": identity.get("key_binding_verified") is True,
                    "protocol_negotiated": response.get("protocol_negotiated") is True,
                    # A remote consent flag is not a bilateral signed admission.
                    "bilateral_consent_signed": False,
                    "nonce_challenge_verified": False,
                    "membership_lease_persisted": False,
                })
                if first_success is None:
                    first_success = {
                        "status": "AUTHENTICATED_EXCHANGE_VERIFIED",
                        "peer_id": identity["peer_id"],
                        "transport": registration.transport_id,
                        "response": response,
                        "authenticated": True,
                        "member": False,
                        "local_membership_consent": local_consent,
                        "negotiation_allowed_without_membership_consent": True,
                        "accreditation": accreditation,
                        "federation_consent_verified": (
                            identity.get("federation_consent_verified") is True
                        ),
                    }
                if not attempt_all_transports:
                    first_success["attempted"] = len(attempts)
                    first_success["application_message_sent"] = False
                    first_success["results"] = attempts
                    first_success["successful_transports"] = [registration.transport_id]
                    return first_success
            except Exception as exc:
                attempts.append({
                    "transport": registration.transport_id,
                    "endpoint": endpoint.get("address") or endpoint.get("signaling_url"),
                    "status": "FAILED",
                    "reason": (
                        str(exc) if isinstance(exc, ValueError)
                        else (
                            f"{type(exc).__name__}:{str(exc)}"
                            if isinstance(exc, (TypeError, RuntimeError, AttributeError))
                            else type(exc).__name__
                        )
                    )[:160],
                })
        if len(attempts) >= max_attempts:
            break

    if first_success is not None:
        first_success.update({
            "attempted": len(attempts),
            "application_message_sent": False,
            "results": attempts,
            "successful_transports": sorted({
                item["transport"] for item in attempts
                if item.get("status") == "AUTHENTICATED_EXCHANGE_VERIFIED"
            }),
            "transport_attempts": len(attempts),
        })
        return first_success

    return {
        "status": "NO_AUTHENTICATED_TRANSPORT_EXCHANGE",
        "attempted": len(attempts),
        "authenticated": False,
        "application_message_sent": False,
        "member": False,
        "results": attempts,
        "successful_transports": [],
        "transport_attempts": len(attempts),
    }


class Libp2pInteropAdapter:
    """Native libp2p implementation of the generic transport adapter contract."""

    transport_id = "libp2p"

    def __init__(self, host: Any, signing_key: Any, format_registry: Any):
        self.host = host
        self.signing_key = signing_key
        self.format_registry = format_registry

    def supports(self, endpoint: dict[str, Any]) -> bool:
        return endpoint.get("transport") == self.transport_id and endpoint.get("peer_handle") is not None

    async def connect(self, endpoint: dict[str, Any]) -> Any:
        from omega.interoperability import INTEROP_PROTOCOL_ID
        return await self.host.new_stream(
            endpoint["peer_handle"], [INTEROP_PROTOCOL_ID]
        )

    async def authenticate(
        self, channel: Any, *, expected_peer_id: str | None,
        local_membership_consent: bool = False,
    ) -> dict[str, Any]:
        import secrets
        from omega.interoperability import _hello
        from omega.libp2p_federation import (
            _peer_text, _read_frame, _verify_document, _write_frame,
        )
        local_peer = _peer_text(self.host.get_id())
        remote_peer = _peer_text(channel.muxed_conn.peer_id)
        if expected_peer_id is not None and remote_peer != expected_peer_id:
            raise ValueError("PEER_DIALED_ID_MISMATCH")
        nonce = secrets.token_hex(32)
        await _write_frame(channel, _hello(
            self.signing_key, local_peer, ["interop.negotiate"], nonce,
            consent=local_membership_consent,
        ))
        remote_hello = await _read_frame(channel)
        identity = _verify_document(
            remote_hello, expected_peer_id=remote_peer,
            expected_challenge=nonce, require_consent=False,
        )
        return {
            "authenticated": True,
            "key_binding_verified": True,
            "peer_id": remote_peer,
            "public_key": identity["public_key"],
            "identity": identity,
            "federation_consent_verified": identity.get("consent") is True,
        }

    async def exchange(self, channel: Any, message: dict[str, Any]) -> dict[str, Any]:
        from omega.interoperability import (
            _signed_manifest, _verify_signed_manifest,
            build_capability_manifest, negotiate_capabilities,
        )
        from omega.libp2p_federation import (
            _peer_text, _read_frame, _write_frame,
        )
        remote_peer = _peer_text(channel.muxed_conn.peer_id)
        local_peer = _peer_text(self.host.get_id())
        remote_identity = message.get("_authenticated_identity")
        if not isinstance(remote_identity, dict):
            raise ValueError("PEER_AUTHENTICATED_IDENTITY_MISSING")
        local_manifest = build_capability_manifest(self.format_registry)
        await _write_frame(channel, _signed_manifest(
            self.signing_key, sender_peer_id=local_peer,
            recipient_peer_id=remote_peer, manifest=local_manifest,
        ))
        response = await _read_frame(channel)
        remote_manifest = _verify_signed_manifest(
            response, remote_identity["public_key"],
            expected_sender=remote_peer, expected_recipient=local_peer,
            expected_manifest_schema="IAOGPT_INTEROP_NEGOTIATION_V1",
        )
        agreed = negotiate_capabilities(
            local_manifest, remote_manifest.get("local", {})
        )
        if agreed != remote_manifest.get("agreed"):
            raise ValueError("INTEROP_NEGOTIATION_RESULT_MISMATCH")
        return {
            "type": "iaogpt.interop.negotiated",
            "protocol_negotiated": True,
            "agreed": agreed,
            "remote_manifest": remote_manifest.get("local", {}),
        }

    async def close(self, channel: Any) -> None:
        await channel.close()


def register_libp2p_transport_adapter(
    registry: PeerTransportRegistry,
    *,
    host: Any,
    signing_key: Any,
    format_registry: Any,
    priority: int = 10,
) -> None:
    """Install the existing authenticated libp2p interop as one native driver."""
    registry.register(
        Libp2pInteropAdapter(host, signing_key, format_registry),
        priority=priority,
    )


def register_all_peer_transport_adapters(
    registry: PeerTransportRegistry,
    *,
    host: Any,
    local_peer_id: str,
    signing_key: Any,
    format_registry: Any,
) -> PeerTransportRegistry:
    """Install every in-tree transport driver into one shared negotiation registry.

    Optional QUIC/WebRTC/MQTT dependencies are loaded only when their adapter
    dials an endpoint. No remote code is loaded and no relay is introduced.
    """
    from omega.native_peer_transports import register_native_peer_transports
    from omega.advanced_peer_transports import register_advanced_peer_transports

    register_libp2p_transport_adapter(
        registry, host=host, signing_key=signing_key,
        format_registry=format_registry, priority=10,
    )
    common = {
        "local_peer_id": local_peer_id,
        "signing_key": signing_key,
        "format_registry": format_registry,
    }
    register_native_peer_transports(registry, **common)
    register_advanced_peer_transports(registry, **common)
    return registry


def attach_peer_transport_registry(
    federation_node: Any,
    *,
    host: Any,
    local_peer_id: str,
    signing_key: Any,
    format_registry: Any,
) -> PeerTransportRegistry:
    """Attach the unified native transport registry to the live federation node."""
    registry = PeerTransportRegistry()
    register_all_peer_transport_adapters(
        registry, host=host, local_peer_id=local_peer_id,
        signing_key=signing_key, format_registry=format_registry,
    )
    federation_node.peer_transport_registry = registry
    return registry
