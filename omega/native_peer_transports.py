"""Native HTTP, WebSocket and MQTT peer transports.

Each adapter uses a bounded, signed IAOGPT interoperability handshake. The
remote endpoint must expose the documented native protocol; transport reachability
alone never authenticates a peer or grants federation membership.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import queue
import secrets
import socket
import ssl
import threading
from dataclasses import dataclass
from functools import partial
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import trio

from omega.universal_peer_interop import PeerTransportRegistry


MAX_FRAME_BYTES = 1_048_576
DEFAULT_TIMEOUT = 10
HTTP_PATH = "/.well-known/iaogpt/interop/1.0.0"



async def _ensure_public_peer_host(host: str, port: int) -> None:
    """Reject DNS names that currently resolve to private or special-use addresses."""
    if _is_loopback(host):
        return
    try:
        results = await trio.to_thread.run_sync(
            partial(socket.getaddrinfo, host, port, type=socket.SOCK_STREAM),
        )
        addresses = {
            ipaddress.ip_address(item[4][0])
            for item in results if item and len(item) > 4 and item[4]
        }
    except Exception as exc:
        raise ValueError("NATIVE_PEER_HOST_RESOLUTION_FAILED") from exc
    if not addresses or any(not address.is_global for address in addresses):
        raise ValueError("NATIVE_PEER_HOST_RESOLVES_NON_PUBLIC")


def _wire_helpers():
    from omega.interoperability import (
        _signed_manifest, _verify_signed_manifest,
        build_capability_manifest, negotiate_capabilities,
    )
    from omega.libp2p_federation import _hello, _verify_document
    return (
        _hello, _verify_document, _signed_manifest, _verify_signed_manifest,
        build_capability_manifest, negotiate_capabilities,
    )


def _json_bytes(value: dict[str, Any]) -> bytes:
    # Every signed native transport uses the exact federation wire encoder.
    # This prevents HTTP/WS/MQTT/QUIC/WebRTC from drifting in JSON semantics.
    from omega.libp2p_federation import _canonical

    raw = _canonical(value)
    if len(raw) > MAX_FRAME_BYTES:
        raise ValueError("NATIVE_INTEROP_FRAME_TOO_LARGE")
    return raw


def _json_value(raw: bytes | str) -> dict[str, Any]:
    if isinstance(raw, str):
        raw = raw.encode()
    if not isinstance(raw, bytes) or len(raw) > MAX_FRAME_BYTES:
        raise ValueError("NATIVE_INTEROP_FRAME_INVALID")
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("NATIVE_INTEROP_DOCUMENT_INVALID")
    return value


class _SignedAdapter:
    """Shared signed identity and capability negotiation for native channels."""

    def __init__(self, *, local_peer_id: str, signing_key: Any, format_registry: Any):
        if not isinstance(local_peer_id, str) or not local_peer_id:
            raise ValueError("NATIVE_INTEROP_LOCAL_PEER_ID_REQUIRED")
        self.local_peer_id = local_peer_id
        self.signing_key = signing_key
        self.format_registry = format_registry

    async def authenticate(
        self, channel: Any, *, expected_peer_id: str | None,
        local_membership_consent: bool = False,
    ) -> dict[str, Any]:
        hello_fn, verify_fn, *_ = _wire_helpers()
        nonce = secrets.token_hex(32)
        await self._send(channel, hello_fn(
            self.signing_key, self.local_peer_id, ["interop.negotiate"], nonce,
            consent=local_membership_consent,
        ))
        remote = await self._receive(channel)
        if expected_peer_id is None:
            raise ValueError("NATIVE_INTEROP_EXPECTED_PEER_ID_REQUIRED")
        identity = verify_fn(
            remote, expected_challenge=nonce, require_consent=False,
        )
        if expected_peer_id not in {
            identity.get("libp2p_peer_id"), identity.get("node_id"),
        }:
            raise ValueError("NATIVE_PEER_IDENTITY_MISMATCH")
        return {
            "authenticated": True,
            "key_binding_verified": True,
            "peer_id": expected_peer_id,
            "public_key": identity["public_key"],
            "identity": identity,
            "handshake_consent_verified": identity.get("consent") is True,
            "federation_consent_verified": False,
        }

    async def exchange(self, channel: Any, message: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(message.get("_authenticated_identity"), dict):
            raise ValueError("PEER_AUTHENTICATED_IDENTITY_MISSING")
        (_, _, signed_fn, verify_manifest_fn, manifest_fn, negotiate_fn) = _wire_helpers()
        remote_identity = message["_authenticated_identity"]
        remote_peer = remote_identity["peer_id"]
        local_manifest = manifest_fn(self.format_registry)
        await self._send(channel, signed_fn(
            self.signing_key, sender_peer_id=self.local_peer_id,
            recipient_peer_id=remote_peer, manifest=local_manifest,
        ))
        response = await self._receive(channel)
        remote_manifest = verify_manifest_fn(
            response, remote_identity["public_key"],
            expected_sender=remote_peer, expected_recipient=self.local_peer_id,
            expected_manifest_schema="IAOGPT_INTEROP_NEGOTIATION_V1",
        )
        agreed = negotiate_fn(local_manifest, remote_manifest.get("local", {}))
        if agreed != remote_manifest.get("agreed"):
            raise ValueError("INTEROP_NEGOTIATION_RESULT_MISMATCH")
        return {
            "type": "iaogpt.interop.negotiated",
            "agreed": agreed,
            "remote_manifest": remote_manifest.get("local", {}),
        }


@dataclass
class _HTTPChannel:
    url: str
    timeout: float
    _next_response: bytes | None = None


class HTTPPeerTransportAdapter(_SignedAdapter):
    """HTTP/1.1 + TLS JSON transport using a well-known IAOGPT endpoint."""

    transport_id = "http"

    def supports(self, endpoint: dict[str, Any]) -> bool:
        return endpoint.get("transport") == "http" and isinstance(endpoint.get("address"), str)

    async def connect(self, endpoint: dict[str, Any]) -> _HTTPChannel:
        parsed = urlsplit(endpoint["address"])
        if parsed.scheme not in {"https", "http"} or not parsed.hostname:
            raise ValueError("HTTP_PEER_URL_INVALID")
        if parsed.scheme == "http" and not _is_loopback(parsed.hostname):
            raise ValueError("HTTP_INSECURE_REMOTE_ENDPOINT_BLOCKED")
        await _ensure_public_peer_host(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
        path = endpoint.get("path", parsed.path or HTTP_PATH)
        if not isinstance(path, str) or not path.startswith("/") or len(path) > 256:
            raise ValueError("HTTP_PEER_PATH_INVALID")
        timeout = min(float(endpoint.get("timeout_seconds", DEFAULT_TIMEOUT)), 30.0)
        url = urlunsplit((parsed.scheme, parsed.netloc, path, parsed.query, ""))
        return _HTTPChannel(url, timeout)

    async def _send(self, channel: _HTTPChannel, value: dict[str, Any]) -> None:
        parsed = urlsplit(channel.url)

        def post() -> tuple[int, bytes]:
            connection_type = (
                http.client.HTTPSConnection if parsed.scheme == "https"
                else http.client.HTTPConnection
            )
            options: dict[str, Any] = {"timeout": channel.timeout}
            if parsed.scheme == "https":
                options["context"] = ssl.create_default_context()
            connection = connection_type(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80), **options)
            request_path = parsed.path or "/"
            if parsed.query:
                request_path += "?" + parsed.query
            try:
                connection.request(
                    "POST", request_path, body=_json_bytes(value),
                    headers={"content-type": "application/json", "accept": "application/json"},
                )
                response = connection.getresponse()
                return response.status, response.read(MAX_FRAME_BYTES + 1)
            finally:
                connection.close()

        status, content = await trio.to_thread.run_sync(post)
        if status not in {200, 201, 202}:
            raise ValueError(f"HTTP_INTEROP_STATUS_{status}")
        if len(content) > MAX_FRAME_BYTES:
            raise ValueError("NATIVE_INTEROP_FRAME_TOO_LARGE")
        channel._next_response = content

    async def _receive(self, channel: _HTTPChannel) -> dict[str, Any]:
        raw = getattr(channel, "_next_response", None)
        if raw is None:
            raise ValueError("HTTP_INTEROP_RESPONSE_MISSING")
        del channel._next_response
        return _json_value(raw)

    async def close(self, channel: _HTTPChannel) -> None:
        return None


@dataclass
class _WebSocketChannel:
    context: Any
    websocket: Any


class WebSocketPeerTransportAdapter(_SignedAdapter):
    """WebSocket JSON transport over ws:// loopback or certificate-validated wss://."""

    transport_id = "websocket"

    def supports(self, endpoint: dict[str, Any]) -> bool:
        return endpoint.get("transport") == "websocket" and isinstance(endpoint.get("address"), str)

    async def connect(self, endpoint: dict[str, Any]) -> _WebSocketChannel:
        parsed = urlsplit(endpoint["address"])
        if parsed.scheme not in {"wss", "ws"} or not parsed.hostname:
            raise ValueError("WEBSOCKET_PEER_URL_INVALID")
        if parsed.scheme == "ws" and not _is_loopback(parsed.hostname):
            raise ValueError("WEBSOCKET_INSECURE_REMOTE_ENDPOINT_BLOCKED")
        await _ensure_public_peer_host(parsed.hostname, parsed.port or (443 if parsed.scheme == "wss" else 80))
        from trio_websocket import open_websocket_url

        context = open_websocket_url(
            endpoint["address"], connect_timeout=min(
                float(endpoint.get("timeout_seconds", DEFAULT_TIMEOUT)), 30.0,
            ), max_message_size=MAX_FRAME_BYTES,
        )
        websocket = await context.__aenter__()
        return _WebSocketChannel(context, websocket)

    async def _send(self, channel: _WebSocketChannel, value: dict[str, Any]) -> None:
        await channel.websocket.send_message(_json_bytes(value).decode("utf-8"))

    async def _receive(self, channel: _WebSocketChannel) -> dict[str, Any]:
        return _json_value(await channel.websocket.get_message())

    async def close(self, channel: _WebSocketChannel) -> None:
        await channel.context.__aexit__(None, None, None)


@dataclass
class _MQTTChannel:
    client: Any
    request_topic: str
    response_topic: str
    responses: queue.Queue
    timeout: float
    _next_response: dict[str, Any] | None = None


class MQTTPeerTransportAdapter(_SignedAdapter):
    """MQTT 3.1.1/5 request-response transport with TLS and correlation IDs.

    The remote peer must subscribe to the request topic and publish each reply
    to the supplied response topic, echoing correlation_id. Credentials are
    never accepted from an untrusted peer descriptor.
    """

    transport_id = "mqtt"

    def supports(self, endpoint: dict[str, Any]) -> bool:
        return endpoint.get("transport") == "mqtt" and isinstance(endpoint.get("address"), str)

    async def connect(self, endpoint: dict[str, Any]) -> _MQTTChannel:
        parsed = urlsplit(endpoint["address"])
        if parsed.scheme not in {"mqtt", "mqtts"} or not parsed.hostname:
            raise ValueError("MQTT_BROKER_URL_INVALID")
        tls = parsed.scheme == "mqtts"
        if not tls and not _is_loopback(parsed.hostname):
            raise ValueError("MQTT_INSECURE_REMOTE_BROKER_BLOCKED")
        await _ensure_public_peer_host(parsed.hostname, parsed.port or (8883 if tls else 1883))
        try:
            import paho.mqtt.client as mqtt
        except ImportError as exc:
            raise RuntimeError("MQTT_OPTIONAL_DEPENDENCY_MISSING") from exc
        port = parsed.port or (8883 if tls else 1883)
        topic = endpoint.get("topic")
        if not isinstance(topic, str) or not topic or len(topic) > 256 or "+" in topic or "#" in topic:
            raise ValueError("MQTT_INTEROP_TOPIC_INVALID")
        token = secrets.token_hex(24)
        response_topic = f"{topic}/responses/{token}"
        responses: queue.Queue = queue.Queue(maxsize=32)
        client = mqtt.Client(
            callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
            client_id=f"iao-{token[:20]}",
            protocol=mqtt.MQTTv311,
        )
        if tls:
            client.tls_set()
        def on_message(_client, _userdata, msg):
            try:
                responses.put_nowait(bytes(msg.payload))
            except queue.Full:
                pass
        client.on_message = on_message
        connected = threading.Event()
        client.on_connect = lambda *_args: connected.set()
        await trio.to_thread.run_sync(partial(client.connect, parsed.hostname, port, 30))
        client.loop_start()
        is_connected = await trio.to_thread.run_sync(
            partial(connected.wait, min(float(endpoint.get("timeout_seconds", DEFAULT_TIMEOUT)), 30.0))
        )
        if not is_connected:
            client.loop_stop()
            client.disconnect()
            raise TimeoutError("MQTT_BROKER_CONNECT_TIMEOUT")
        result = await trio.to_thread.run_sync(
            partial(client.subscribe, response_topic, qos=1)
        )
        if result[0] != mqtt.MQTT_ERR_SUCCESS:
            client.loop_stop()
            client.disconnect()
            raise ValueError("MQTT_RESPONSE_SUBSCRIBE_FAILED")
        return _MQTTChannel(client, topic, response_topic, responses,
                            min(float(endpoint.get("timeout_seconds", DEFAULT_TIMEOUT)), 30.0))

    async def _send(self, channel: _MQTTChannel, value: dict[str, Any]) -> None:
        correlation = secrets.token_hex(16)
        # Keep the Ed25519-signed document byte-for-byte intact. MQTT
        # request metadata belongs in a separate, versioned outer envelope.
        envelope = {
            "schema": "IAOGPT_MQTT_REQUEST_V1",
            "correlation_id": correlation,
            "reply_to": channel.response_topic,
            "document": value,
        }
        info = channel.client.publish(
            channel.request_topic, _json_bytes(envelope), qos=1,
        )
        await trio.to_thread.run_sync(partial(info.wait_for_publish, timeout=channel.timeout))
        deadline = trio.current_time() + channel.timeout
        while True:
            remaining = deadline - trio.current_time()
            if remaining <= 0:
                raise TimeoutError("MQTT_INTEROP_RESPONSE_TIMEOUT")
            try:
                raw = await trio.to_thread.run_sync(
                    partial(channel.responses.get, True, remaining),
                    abandon_on_cancel=True,
                )
            except queue.Empty as exc:
                raise TimeoutError("MQTT_INTEROP_RESPONSE_TIMEOUT") from exc
            response = _json_value(raw)
            if (
                response.get("schema") == "IAOGPT_MQTT_RESPONSE_V1"
                and response.get("correlation_id") == correlation
                and isinstance(response.get("document"), dict)
            ):
                channel._next_response = response
                return

    async def _receive(self, channel: _MQTTChannel) -> dict[str, Any]:
        response = getattr(channel, "_next_response", None)
        if response is None:
            raise ValueError("MQTT_INTEROP_RESPONSE_MISSING")
        del channel._next_response
        return response["document"]

    async def close(self, channel: _MQTTChannel) -> None:
        channel.client.disconnect()
        channel.client.loop_stop()


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress_is_loopback(host)
    except ValueError:
        return False


def ipaddress_is_loopback(host: str) -> bool:
    import ipaddress
    return ipaddress.ip_address(host).is_loopback


def register_native_peer_transports(
    registry: PeerTransportRegistry,
    *,
    local_peer_id: str,
    signing_key: Any,
    format_registry: Any,
) -> None:
    """Register reviewed native drivers; optional libraries load only on dial."""
    common = {
        "local_peer_id": local_peer_id,
        "signing_key": signing_key,
        "format_registry": format_registry,
    }
    registry.register(HTTPPeerTransportAdapter(**common), priority=20)
    registry.register(WebSocketPeerTransportAdapter(**common), priority=30)
    registry.register(MQTTPeerTransportAdapter(**common), priority=40)
