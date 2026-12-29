from __future__ import annotations

import os

import pytest
import trio
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.interoperability import DEFAULT_REGISTRY
from omega.iroh_peer_transport import (
    IROH_ALPN,
    IrohPeerListener,
    IrohPeerTransportAdapter,
    _load_or_create_secret,
    _relay_urls,
    register_iroh_peer_transport,
)
from omega.universal_peer_interop import PeerTransportRegistry, communicate_with_peer


def test_iroh_adapter_only_accepts_endpoint_tickets():
    adapter = IrohPeerTransportAdapter(
        local_peer_id="local",
        signing_key=Ed25519PrivateKey.generate(),
        format_registry=DEFAULT_REGISTRY,
        identity_path="unused.key",
        relay_urls=[],
    )
    assert adapter.supports({
        "transport": "iroh",
        "address": "endpoint1exampleticket",
    })
    assert not adapter.supports({
        "transport": "iroh",
        "address": "https://relay.example.org",
    })
    assert not adapter.supports({
        "transport": "libp2p",
        "address": "endpoint1exampleticket",
    })


def test_iroh_relay_list_is_explicit_bounded_and_https_only():
    assert _relay_urls([]) == []
    assert _relay_urls(["https://relay-a.example/", "https://relay-b.example/"]) == [
        "https://relay-a.example/",
        "https://relay-b.example/",
    ]
    with pytest.raises(ValueError, match="IROH_RELAY_URL_INVALID"):
        _relay_urls(["http://relay.example/"])
    with pytest.raises(ValueError, match="IROH_RELAY_URLS_INVALID"):
        _relay_urls(["https://relay.example/"] * 9)


def test_iroh_identity_key_is_persisted_with_private_permissions(tmp_path):
    path = tmp_path / "runtime" / "iroh.key"
    first = _load_or_create_secret(path)
    second = _load_or_create_secret(path)
    assert len(first) == 32
    assert first == second
    assert path.read_bytes() == first
    if os.name != "nt":
        assert path.stat().st_mode & 0o777 == 0o600


def test_register_iroh_transport_uses_the_universal_registry():
    registry = PeerTransportRegistry()
    adapter = register_iroh_peer_transport(
        registry,
        local_peer_id="legacy-id-is-not-the-iroh-endpoint-id",
        signing_key=Ed25519PrivateKey.generate(),
        format_registry=DEFAULT_REGISTRY,
        identity_path="unused.key",
        relay_urls=[],
    )
    assert adapter.transport_id == "iroh"
    assert "iroh" in registry.transport_ids


def test_iroh_two_endpoints_exchange_signed_identity_without_auto_membership(tmp_path):
    pytest.importorskip("iroh")

    async def scenario():
        server_key = Ed25519PrivateKey.generate()
        client_key = Ed25519PrivateKey.generate()
        listener = IrohPeerListener(
            signing_key=server_key,
            format_registry=DEFAULT_REGISTRY,
            identity_path=tmp_path / "server" / "endpoint.key",
            relay_urls=[],
            local_handshake_consent=False,
        )
        ticket = await listener.start()
        try:
            assert listener.peer_id
            assert ticket.startswith("endpoint")
            adapter = IrohPeerTransportAdapter(
                local_peer_id="client-placeholder",
                signing_key=client_key,
                format_registry=DEFAULT_REGISTRY,
                identity_path=tmp_path / "client" / "endpoint.key",
                relay_urls=[],
            )
            registry = PeerTransportRegistry()
            registry.register(adapter)
            result = await communicate_with_peer(
                {
                    "peer_id": listener.peer_id,
                    "endpoints": [{
                        "transport": "iroh",
                        "address": ticket,
                    }],
                },
                registry=registry,
                message={"type": "interop.hello"},
                local_consent=False,
                timeout_seconds=20,
            )
            assert result["status"] == "AUTHENTICATED_EXCHANGE_VERIFIED", result
            assert result["transport"] == "iroh"
            assert result["authenticated"] is True
            assert result["member"] is False
            assert result["application_message_sent"] is False
            assert result["accreditation"]["level"] == "TRANSPORT_AUTHENTICATED"
            assert result["federation_consent_verified"] is False
        finally:
            await listener.close()

    trio.run(scenario)
