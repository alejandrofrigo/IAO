"""Universal peer transport adapter contract and failure-isolated dialer.

This is an extensible local adapter framework, not a claim that every network
protocol is already implemented. Only locally installed, reviewed adapters run.
Remote endpoints never supply executable adapter code.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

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
        self, channel: Any, *, expected_peer_id: str | None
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
        if (
            not isinstance(transport, str) or not transport or len(transport) > 128
            or not isinstance(address, str) or not address or len(address) > 2048
        ):
            raise ValueError("PEER_ENDPOINT_INVALID")
        result.append(dict(endpoint))
    return result


async def communicate_with_peer(
    peer: dict[str, Any],
    *,
    registry: PeerTransportRegistry,
    message: dict[str, Any],
    local_consent: bool,
    max_attempts: int = 16,
    timeout_seconds: int = 10,
) -> dict[str, Any]:
    """Try every applicable installed adapter until an authenticated exchange.

    The initial exchange must be a non-sensitive protocol hello/negotiation.
    Application operations require their own capability consent. Success here
    proves one real authenticated exchange, not federation membership.
    """
    import trio

    if not isinstance(peer, dict):
        raise ValueError("PEER_DESCRIPTOR_INVALID")
    peer_id = peer.get("peer_id")
    if peer_id is not None and (not isinstance(peer_id, str) or len(peer_id) > 256):
        raise ValueError("PEER_ID_INVALID")
    endpoints = _validate_endpoints(peer.get("endpoints", []))
    if not isinstance(message, dict):
        raise ValueError("PEER_HELLO_INVALID")
    if local_consent is not True:
        return {
            "status": "BLOCKED_LOCAL_CONSENT_REQUIRED",
            "attempted": 0,
            "authenticated": False,
            "application_message_sent": False,
            "member": False,
            "results": [],
        }
    if (
        not isinstance(max_attempts, int) or isinstance(max_attempts, bool)
        or not 1 <= max_attempts <= MAX_ATTEMPTS
        or not isinstance(timeout_seconds, int) or isinstance(timeout_seconds, bool)
        or not 1 <= timeout_seconds <= MAX_TIMEOUT_SECONDS
    ):
        raise ValueError("PEER_COMMUNICATION_LIMIT_INVALID")

    attempts = []
    for endpoint in endpoints:
        for registration in registry.adapters_for(endpoint):
            if len(attempts) >= max_attempts:
                break
            channel = None
            try:
                with trio.fail_after(timeout_seconds):
                    channel = await registration.adapter.connect(endpoint)
                    identity = await registration.adapter.authenticate(
                        channel, expected_peer_id=peer_id
                    )
                    if (
                        not isinstance(identity, dict)
                        or identity.get("authenticated") is not True
                        or not isinstance(identity.get("peer_id"), str)
                        or (peer_id is not None and identity["peer_id"] != peer_id)
                    ):
                        raise ValueError("PEER_IDENTITY_NOT_AUTHENTICATED")
                    response = await registration.adapter.exchange(channel, message)
                    if not isinstance(response, dict):
                        raise ValueError("PEER_PROTOCOL_RESPONSE_INVALID")
                attempts.append({
                    "transport": registration.transport_id,
                    "endpoint": endpoint["address"],
                    "status": "AUTHENTICATED_EXCHANGE_VERIFIED",
                })
                return {
                    "status": "AUTHENTICATED_EXCHANGE_VERIFIED",
                    "peer_id": identity["peer_id"],
                    "transport": registration.transport_id,
                    "response": response,
                    "attempted": len(attempts),
                    "authenticated": True,
                    "application_message_sent": False,
                    "member": False,
                    "federation_consent_verified": (
                        identity.get("federation_consent_verified") is True
                    ),
                    "results": attempts,
                }
            except Exception as exc:
                attempts.append({
                    "transport": registration.transport_id,
                    "endpoint": endpoint["address"],
                    "status": "FAILED",
                    "reason": (
                        str(exc) if isinstance(exc, ValueError)
                        else type(exc).__name__
                    )[:160],
                })
            finally:
                if channel is not None:
                    try:
                        await registration.adapter.close(channel)
                    except Exception:
                        pass
        if len(attempts) >= max_attempts:
            break

    return {
        "status": "NO_AUTHENTICATED_TRANSPORT_EXCHANGE",
        "attempted": len(attempts),
        "authenticated": False,
        "application_message_sent": False,
        "member": False,
        "results": attempts,
    }
