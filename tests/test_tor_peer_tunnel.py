from __future__ import annotations

import asyncio
import json

import pytest

from scripts.tor_peer_tunnel import open_tor_stream, parse_peer_map, run


ONION = "a" * 56 + ".onion"
PEER = "12D3KooW" + "A" * 40


def test_peer_map_validates_onion_peer_identity_and_unique_local_ports():
    peers = parse_peer_map(json.dumps([{
        "onion": ONION, "peer_id": PEER, "local_port": 4101,
    }]))
    assert len(peers) == 1
    assert peers[0].remote_port == 4001


@pytest.mark.parametrize("value", [
    [{"onion": "not-an-onion", "peer_id": PEER, "local_port": 4101}],
    [{"onion": ONION, "peer_id": "invalid", "local_port": 4101}],
    [
        {"onion": ONION, "peer_id": PEER, "local_port": 4101},
        {"onion": ONION, "peer_id": PEER, "local_port": 4101},
    ],
    [{"onion": ONION, "peer_id": PEER, "local_port": 80}],
])
def test_peer_map_rejects_invalid_entries(value):
    with pytest.raises(ValueError):
        parse_peer_map(json.dumps(value))


def test_peer_map_rejects_non_json_and_oversized_maps():
    with pytest.raises(ValueError, match="INVALID_JSON"):
        parse_peer_map("{")
    with pytest.raises(ValueError, match="INVALID"):
        parse_peer_map(json.dumps([{}] * 33))


def test_socks5_uses_domain_atyp_for_onion_remote_resolution():
    async def scenario():
        seen = {}

        async def fake_socks(reader, writer):
            seen["greeting"] = await reader.readexactly(3)
            writer.write(b"\x05\x00")
            await writer.drain()
            header = await reader.readexactly(5)
            size = header[4]
            domain = (await reader.readexactly(size)).decode("ascii")
            remote_port = int.from_bytes(await reader.readexactly(2), "big")
            seen.update(header=header[:4], domain=domain, port=remote_port)
            writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x10\x01")
            await writer.drain()
            await asyncio.sleep(0.05)
            writer.close()
            await writer.wait_closed()

        server = await asyncio.start_server(fake_socks, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            reader, writer = await open_tor_stream("127.0.0.1", port, ONION, 4001)
            assert seen["greeting"] == b"\x05\x01\x00"
            assert seen["header"] == b"\x05\x01\x00\x03"
            assert seen["domain"] == ONION
            assert seen["port"] == 4001
            writer.close()
            await writer.wait_closed()
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(scenario())


def test_tor_socks_proxy_must_be_loopback(monkeypatch):
    monkeypatch.setenv("IAO_TOR_SOCKS_HOST", "8.8.8.8")

    async def scenario():
        with pytest.raises(ValueError, match="MUST_BE_LOOPBACK"):
            await run(["/bin/true"])

    asyncio.run(scenario())
