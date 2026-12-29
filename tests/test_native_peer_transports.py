from __future__ import annotations

import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import socket
import trio
try:
    from trio_websocket import serve_websocket as _serve_websocket
except ImportError:
    _serve_websocket = None

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.interoperability import (
    DEFAULT_REGISTRY, _signed_manifest, _verify_signed_manifest,
    build_capability_manifest, negotiate_capabilities,
)
from omega.libp2p_federation import _hello, _verify_document
from omega.native_peer_transports import (
    HTTPPeerTransportAdapter, WebSocketPeerTransportAdapter,
    MQTTPeerTransportAdapter, register_native_peer_transports,
    _json_bytes, _json_value, _ensure_public_peer_host,
)
from omega.advanced_peer_transports import register_advanced_peer_transports
from omega.universal_peer_interop import PeerTransportRegistry, communicate_with_peer


CLIENT_PEER = "native-test-client"
SERVER_PEER = "native-test-server"


def test_signed_hello_survives_exact_native_wire_serialization():
    key = Ed25519PrivateKey.generate()
    document = _hello(
        key, CLIENT_PEER, ["interop.negotiate"], secrets.token_hex(32),
        consent=True,
    )
    decoded = _json_value(_json_bytes(document))
    verified = _verify_document(decoded, expected_peer_id=CLIENT_PEER)
    assert verified["verified"] is True
    assert verified["public_key"] == document["public_key"]


def _remote_reply(document, *, server_key, server_identity):
    if document.get("protocol") == "iaogpt-federation":
        server_identity["client"] = _verify_document(document, expected_peer_id=CLIENT_PEER)
        return _hello(
            server_key, SERVER_PEER, ["interop.negotiate"], secrets.token_hex(32),
            challenge=document["nonce"], consent=True,
        )
    remote = _verify_signed_manifest(
        document, server_identity["client"]["public_key"],
        expected_sender=CLIENT_PEER, expected_recipient=SERVER_PEER,
    )
    local = build_capability_manifest(DEFAULT_REGISTRY)
    agreed = negotiate_capabilities(local, remote)
    return _signed_manifest(
        server_key, sender_peer_id=SERVER_PEER, recipient_peer_id=CLIENT_PEER,
        manifest={
            "schema": "IAOGPT_INTEROP_NEGOTIATION_V1",
            "local": local, "remote": remote, "agreed": agreed,
        },
    )


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _client_registry(adapter):
    registry = PeerTransportRegistry()
    registry.register(adapter)
    return registry


def test_http_driver_performs_signed_exchange_over_real_loopback_tcp():
    server_key = Ed25519PrivateKey.generate()
    state = {"client": None}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("content-length", "0"))
            document = json.loads(self.rfile.read(length))
            response = _remote_reply(document, server_key=server_key, server_identity=state)
            payload = json.dumps(response).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        async def scenario():
            adapter = HTTPPeerTransportAdapter(
                local_peer_id=CLIENT_PEER, signing_key=Ed25519PrivateKey.generate(),
                format_registry=DEFAULT_REGISTRY,
            )
            result = await communicate_with_peer(
                {"peer_id": SERVER_PEER, "endpoints": [{
                    "transport": "http", "address": f"http://127.0.0.1:{server.server_port}",
                }]},
                registry=_client_registry(adapter), message={"type": "interop.hello"},
                local_consent=True,
            )
            assert result["status"] == "AUTHENTICATED_EXCHANGE_VERIFIED", result.get("results")
            assert result["transport"] == "http"
            assert result["response"]["type"] == "iaogpt.interop.negotiated"
            assert result["member"] is False
        trio.run(scenario)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_websocket_driver_performs_signed_exchange_over_real_loopback_socket():
    pytest.importorskip("trio_websocket")
    from trio_websocket import serve_websocket

    server_key = Ed25519PrivateKey.generate()
    state = {"client": None}

    async def handler(request):
        websocket = await request.accept()
        try:
            for _ in range(2):
                document = json.loads(await websocket.get_message())
                response = _remote_reply(
                    document, server_key=server_key, server_identity=state,
                )
                await websocket.send_message(json.dumps(response))
        finally:
            await websocket.aclose()

    async def scenario():
        port = _free_port()
        async with trio.open_nursery() as nursery:
            await nursery.start(serve_websocket, handler, "127.0.0.1", port, None)
            adapter = WebSocketPeerTransportAdapter(
                local_peer_id=CLIENT_PEER, signing_key=Ed25519PrivateKey.generate(),
                format_registry=DEFAULT_REGISTRY,
            )
            result = await communicate_with_peer(
                {"peer_id": SERVER_PEER, "endpoints": [{
                    "transport": "websocket", "address": f"ws://127.0.0.1:{port}",
                }]},
                registry=_client_registry(adapter), message={"type": "interop.hello"},
                local_consent=True,
            )
            assert result["status"] == "AUTHENTICATED_EXCHANGE_VERIFIED", result.get("results")
            assert result["transport"] == "websocket"
            assert result["response"]["type"] == "iaogpt.interop.negotiated"
            assert result["member"] is False
            nursery.cancel_scope.cancel()

    trio.run(scenario)



def test_native_http_and_websocket_refuse_remote_cleartext():
    async def scenario():
        http = HTTPPeerTransportAdapter(
            local_peer_id=CLIENT_PEER, signing_key=Ed25519PrivateKey.generate(),
            format_registry=DEFAULT_REGISTRY,
        )
        websocket = WebSocketPeerTransportAdapter(
            local_peer_id=CLIENT_PEER, signing_key=Ed25519PrivateKey.generate(),
            format_registry=DEFAULT_REGISTRY,
        )
        with pytest.raises(ValueError, match="HTTP_INSECURE_REMOTE_ENDPOINT_BLOCKED"):
            await http.connect({"transport": "http", "address": "http://203.0.113.8"})
        with pytest.raises(ValueError, match="WEBSOCKET_INSECURE_REMOTE_ENDPOINT_BLOCKED"):
            await websocket.connect({"transport": "websocket", "address": "ws://203.0.113.8"})
    trio.run(scenario)


def test_native_mqtt_refuses_remote_cleartext_broker():
    async def scenario():
        adapter = MQTTPeerTransportAdapter(
            local_peer_id=CLIENT_PEER, signing_key=Ed25519PrivateKey.generate(),
            format_registry=DEFAULT_REGISTRY,
        )
        with pytest.raises(ValueError, match="MQTT_INSECURE_REMOTE_BROKER_BLOCKED"):
            await adapter.connect({
                "transport": "mqtt", "address": "mqtt://203.0.113.8",
                "topic": "iao/interop/test",
            })
    trio.run(scenario)



def test_federation_registers_all_native_transport_drivers_including_iroh():
    registry = PeerTransportRegistry()
    common = {
        "local_peer_id": CLIENT_PEER,
        "signing_key": Ed25519PrivateKey.generate(),
        "format_registry": DEFAULT_REGISTRY,
    }
    register_native_peer_transports(registry, **common)
    register_advanced_peer_transports(registry, **common)
    assert set(registry.transport_ids) == {
        "http", "websocket", "mqtt", "quic", "webrtc", "iroh",
    }


def test_native_endpoint_dns_resolution_blocks_private_and_special_use_addresses(monkeypatch):
    def private_resolution(*_args, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.30.40", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", private_resolution)

    async def scenario():
        with pytest.raises(ValueError, match="NATIVE_PEER_HOST_RESOLVES_NON_PUBLIC"):
            await _ensure_public_peer_host("peer.example.org", 443)
        await _ensure_public_peer_host("127.0.0.1", 443)

    trio.run(scenario)


