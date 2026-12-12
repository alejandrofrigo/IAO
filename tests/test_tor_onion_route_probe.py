from __future__ import annotations

import base64
import json
import socket
import threading

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from tools.verify_tor_onion_route import DOMAIN, sign_route_receipt, verify_onion_tcp_route


def _socks_server(reply_code: int = 0):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    captured = {}

    def serve():
        conn, _ = listener.accept()
        with conn:
            captured["greeting"] = conn.recv(3)
            conn.sendall(b"\x05\x00")
            captured["request"] = conn.recv(4)
            domain_len = conn.recv(1)[0]
            captured["domain"] = conn.recv(domain_len)
            captured["port"] = conn.recv(2)
            conn.sendall(bytes([5, reply_code, 0, 1, 127, 0, 0, 1, 0x10, 0x01]))
        listener.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return port, captured, thread


def test_independent_socks5_onion_route_probe_and_signed_receipt(tmp_path):
    onion = "a" * 56 + ".onion"
    socks_port, captured, thread = _socks_server()
    result = verify_onion_tcp_route("127.0.0.1", socks_port, onion, 4001)
    thread.join(timeout=2)
    assert result["status"] == "ONION_TCP_ROUTE_VERIFIED"
    assert captured["greeting"] == b"\x05\x01\x00"
    assert captured["request"] == b"\x05\x01\x00\x03"
    assert captured["domain"] == onion.encode("ascii")
    assert captured["port"] == (4001).to_bytes(2, "big")

    identity = tmp_path / "node-ed25519.key"
    receipt = sign_route_receipt(result, identity)
    signature = base64.b64decode(receipt.pop("signature"))
    public = bytes.fromhex(receipt["public_key"])
    Ed25519PublicKey.from_public_bytes(public).verify(
        signature,
        DOMAIN + json.dumps(receipt, sort_keys=True, separators=(",", ":"),
                            ensure_ascii=False).encode(),
    )
    assert receipt["status"] == "ONION_TCP_ROUTE_VERIFIED"


def test_onion_probe_fails_closed_when_socks_cannot_reach_service():
    socks_port, _captured, thread = _socks_server(reply_code=5)
    with pytest.raises(ConnectionError, match="SOCKS_CODE_5"):
        verify_onion_tcp_route("127.0.0.1", socks_port, "b" * 56 + ".onion")
    thread.join(timeout=2)


@pytest.mark.parametrize("hostname", ["example.com", "x" * 55 + ".onion", "x" * 56 + ".onion/"])
def test_onion_probe_rejects_non_v3_onion_names(hostname):
    with pytest.raises(ValueError, match="INVALID_V3_ONION_HOSTNAME"):
        verify_onion_tcp_route("127.0.0.1", 9050, hostname)
