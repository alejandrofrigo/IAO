from __future__ import annotations

import ipaddress
import json
import secrets
import shutil
import socket
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import trio
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from omega.advanced_peer_transports import (
    QUICPeerTransportAdapter, WebRTCPeerTransportAdapter, _AsyncioRunner,
    _configured_webrtc_ice_servers,
)
from omega.interoperability import (
    DEFAULT_REGISTRY, _signed_manifest, _verify_signed_manifest,
    build_capability_manifest, negotiate_capabilities,
)
from omega.libp2p_federation import _hello, _verify_document
from omega.native_peer_transports import MQTTPeerTransportAdapter
from omega.universal_peer_interop import PeerTransportRegistry, communicate_with_peer

CLIENT_PEER = "native-test-client"
SERVER_PEER = "native-test-server"


def _remote_reply(document, *, server_key, state):
    if document.get("protocol") == "iaogpt-federation":
        state["client"] = _verify_document(document, expected_peer_id=CLIENT_PEER)
        return _hello(
            server_key, SERVER_PEER, ["interop.negotiate"], secrets.token_hex(32),
            challenge=document["nonce"], consent=True,
        )
    remote = _verify_signed_manifest(
        document, state["client"]["public_key"],
        expected_sender=CLIENT_PEER, expected_recipient=SERVER_PEER,
    )
    local = build_capability_manifest(DEFAULT_REGISTRY)
    agreed = negotiate_capabilities(local, remote)
    return _signed_manifest(
        server_key, sender_peer_id=SERVER_PEER, recipient_peer_id=CLIENT_PEER,
        manifest={"schema": "IAOGPT_INTEROP_NEGOTIATION_V1",
                  "local": local, "remote": remote, "agreed": agreed},
    )


def _registry(adapter):
    result = PeerTransportRegistry()
    result.register(adapter)
    return result


def _free_tcp_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _certificate(tmp_path: Path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .sign(key, algorithm=hashes.SHA256())
    )
    cert_path = tmp_path / "quic-peer-cert.pem"
    key_path = tmp_path / "quic-peer-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    return cert_path, key_path


def test_quic_driver_performs_signed_exchange_over_real_loopback_quic(tmp_path):
    pytest.importorskip("aioquic")
    from aioquic.asyncio import QuicConnectionProtocol, serve
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import StreamDataReceived

    server_key = Ed25519PrivateKey.generate()
    state = {"client": None}

    class PeerProtocol(QuicConnectionProtocol):
        def quic_event_received(self, event):
            if not isinstance(event, StreamDataReceived):
                return
            data = event.data
            if len(data) < 4:
                return
            length = int.from_bytes(data[:4], "big")
            if length <= 0 or length > 1_048_576 or len(data) < length + 4:
                return
            document = json.loads(data[4:4 + length])
            response = _remote_reply(document, server_key=server_key, state=state)
            payload = json.dumps(response, sort_keys=True, separators=(",", ":")).encode()
            frame = len(payload).to_bytes(4, "big") + payload
            self._quic.send_stream_data(event.stream_id, frame, end_stream=False)
            self.transmit()

    cert_path, key_path = _certificate(tmp_path)
    configuration = QuicConfiguration(
        is_client=False, alpn_protocols=["iao-peer-interop/1"],
    )
    configuration.load_cert_chain(str(cert_path), str(key_path))
    server_runner = _AsyncioRunner()

    async def start_server():
        server = await serve(
            "127.0.0.1", 0, configuration=configuration,
            create_protocol=PeerProtocol,
        )
        port = server._transport.get_extra_info("sockname")[1]
        return server, port

    server, port = trio.run(server_runner.call, start_server())
    try:
        async def scenario():
            adapter = QUICPeerTransportAdapter(
                local_peer_id=CLIENT_PEER, signing_key=Ed25519PrivateKey.generate(),
                format_registry=DEFAULT_REGISTRY,
            )
            result = await communicate_with_peer(
                {"peer_id": SERVER_PEER, "endpoints": [{
                    "transport": "quic", "address": f"quic://127.0.0.1:{port}",
                    "ca_file": str(cert_path),
                }]},
                registry=_registry(adapter), message={"type": "interop.hello"},
                local_consent=True, timeout_seconds=20,
            )
            assert result["status"] == "AUTHENTICATED_EXCHANGE_VERIFIED", result.get("results")
            assert result["transport"] == "quic"
            assert result["response"]["type"] == "iaogpt.interop.negotiated"
            assert result["member"] is False
        trio.run(scenario)
    finally:
        async def stop_server():
            server.close()
        trio.run(server_runner.call, stop_server())
        server_runner.close()


def test_webrtc_ice_configuration_supports_stun_and_authenticated_turn(monkeypatch):
    pytest.importorskip("aiortc")
    monkeypatch.setenv("IAO_WEBRTC_ICE_SERVERS_JSON", json.dumps([
        {"urls": ["stun:stun.example.net:3478"]},
        {"urls": ["turns:relay.example.net:5349"], "username": "peer",
         "credential": "local-secret"},
    ]))
    servers = _configured_webrtc_ice_servers()
    assert len(servers) == 2
    assert servers[0].urls == ["stun:stun.example.net:3478"]
    assert servers[1].username == "peer"
    assert servers[1].credential == "local-secret"


def test_webrtc_ice_configuration_rejects_turn_without_credentials(monkeypatch):
    pytest.importorskip("aiortc")
    monkeypatch.setenv("IAO_WEBRTC_ICE_SERVERS_JSON", json.dumps([
        {"urls": ["turn:relay.example.net:3478"]},
    ]))
    with pytest.raises(ValueError, match="WEBRTC_TURN_CREDENTIALS_REQUIRED"):
        _configured_webrtc_ice_servers()


def test_webrtc_driver_performs_signed_exchange_over_real_loopback_datachannel():
    pytest.importorskip("aiortc")
    from aiohttp import web
    from aiortc import RTCPeerConnection, RTCSessionDescription

    server_key = Ed25519PrivateKey.generate()
    state = {"client": None}
    peer_connections = set()
    server_runner = _AsyncioRunner()

    async def start_server():
        async def offer(request):
            params = await request.json()
            pc = RTCPeerConnection()
            peer_connections.add(pc)

            @pc.on("datachannel")
            def on_datachannel(channel):
                @channel.on("message")
                def on_message(message):
                    document = json.loads(message)
                    response = _remote_reply(document, server_key=server_key, state=state)
                    channel.send(json.dumps(response))

            await pc.setRemoteDescription(RTCSessionDescription(
                sdp=params["sdp"], type=params["type"],
            ))
            answer = await pc.createAnswer()
            await pc.setLocalDescription(answer)
            return web.json_response({
                "sdp": pc.localDescription.sdp,
                "type": pc.localDescription.type,
            })

        app = web.Application()
        app.router.add_post("/offer", offer)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        return runner, port

    server, port = trio.run(server_runner.call, start_server())
    try:
        async def scenario():
            adapter = WebRTCPeerTransportAdapter(
                local_peer_id=CLIENT_PEER, signing_key=Ed25519PrivateKey.generate(),
                format_registry=DEFAULT_REGISTRY,
            )
            result = await communicate_with_peer(
                {"peer_id": SERVER_PEER, "endpoints": [{
                    "transport": "webrtc",
                    "signaling_url": f"http://127.0.0.1:{port}/offer",
                }]},
                registry=_registry(adapter), message={"type": "interop.hello"},
                local_consent=True, timeout_seconds=25,
            )
            assert result["status"] == "AUTHENTICATED_EXCHANGE_VERIFIED", result.get("results")
            assert result["transport"] == "webrtc"
            assert result["response"]["type"] == "iaogpt.interop.negotiated"
            assert result["member"] is False
        trio.run(scenario)
    finally:
        async def cleanup():
            for pc in tuple(peer_connections):
                await pc.close()
            await server.cleanup()
        trio.run(server_runner.call, cleanup())
        server_runner.close()


@pytest.mark.skipif(shutil.which("mosquitto") is None, reason="mosquitto broker is not installed")
def test_mqtt_driver_performs_signed_exchange_with_real_local_broker():
    mqtt = pytest.importorskip("paho.mqtt.client")

    port = _free_tcp_port()
    broker = subprocess.Popen(
        ["mosquitto", "-p", str(port)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    deadline = time.time() + 8
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.1)
    else:
        broker.terminate()
        pytest.fail("mosquitto did not start")

    server_key = Ed25519PrivateKey.generate()
    state = {"client": None}
    connected = threading.Event()
    server_client = mqtt.Client(
        callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
        client_id="iaogpt-mqtt-test-peer",
    )

    def on_connect(client, _userdata, _flags, _reason, _properties):
        client.subscribe("iaogpt/interop/test-peer", qos=1)
        connected.set()

    def on_message(client, _userdata, message):
        request = json.loads(message.payload)
        assert request.get("schema") == "IAOGPT_MQTT_REQUEST_V1"
        response = _remote_reply(
            request["document"], server_key=server_key, state=state,
        )
        envelope = {
            "schema": "IAOGPT_MQTT_RESPONSE_V1",
            "correlation_id": request["correlation_id"],
            "document": response,
        }
        client.publish(request["reply_to"], json.dumps(envelope), qos=1)

    server_client.on_connect = on_connect
    server_client.on_message = on_message
    server_client.connect("127.0.0.1", port, 30)
    server_client.loop_start()
    try:
        assert connected.wait(5)
        async def scenario():
            adapter = MQTTPeerTransportAdapter(
                local_peer_id=CLIENT_PEER, signing_key=Ed25519PrivateKey.generate(),
                format_registry=DEFAULT_REGISTRY,
            )
            result = await communicate_with_peer(
                {"peer_id": SERVER_PEER, "endpoints": [{
                    "transport": "mqtt", "address": f"mqtt://127.0.0.1:{port}",
                    "topic": "iaogpt/interop/test-peer",
                }]},
                registry=_registry(adapter), message={"type": "interop.hello"},
                local_consent=True, timeout_seconds=20,
            )
            assert result["status"] == "AUTHENTICATED_EXCHANGE_VERIFIED", result.get("results")
            assert result["transport"] == "mqtt"
            assert result["response"]["type"] == "iaogpt.interop.negotiated"
            assert result["member"] is False
        trio.run(scenario)
    finally:
        server_client.disconnect()
        server_client.loop_stop()
        broker.terminate()
        broker.wait(timeout=5)
