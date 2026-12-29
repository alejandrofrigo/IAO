from __future__ import annotations

import os

import pytest
import trio
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.interoperability import DEFAULT_REGISTRY
from omega.iroh_peer_transport import (
    IrohPeerListener,
    IrohPeerTransportAdapter,
    _load_or_create_secret,
    _relay_urls,
    register_iroh_peer_transport,
    send_iroh_signed_application_message,
)
from omega.universal_peer_interop import (
    PeerTransportRegistry, _validate_endpoints, communicate_with_peer,
)
from omega.sovereign_peer_cycle import SovereignPeerLedger
from omega.transport_identity_binding import (
    create_transport_identity_binding,
    verify_transport_identity_binding,
)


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



def test_universal_peer_descriptor_accepts_bounded_iroh_ticket_length():
    endpoint = {
        "transport": "iroh",
        "address": "endpoint" + ("x" * 2500),
    }
    assert _validate_endpoints([endpoint]) == [endpoint]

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
    assert registry.adapter_for("iroh") is adapter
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
            assert listener.endpoint_id
            assert listener.peer_id != listener.endpoint_id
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

def test_persistent_federation_runtime_has_explicit_iroh_listener_opt_in():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    runtime = (root / "tools" / "iao_libp2p_federation_node.py").read_text(encoding="utf-8")
    assert 'IAO_IROH_LISTENER_ENABLED' in runtime
    assert 'iroh_listener = IrohPeerListener(' in runtime
    assert 'iroh_ticket = await iroh_listener.start()' in runtime
    assert '"iroh_listener": iroh_listener_status' in runtime
    assert 'await iroh_listener.close()' in runtime
    assert 'native_endpoints + [{' in runtime
    assert 'SIGNED_DHT_RECORD_AND_GOSSIPSUB' in runtime
    assert 'record_key = "/iao/peer/" + _node_identity(app_key)[0]' in runtime
    assert '"membership_granted": False' in runtime
    assert '"discovery_published": False' in runtime

def test_iroh_two_peers_complete_signed_basic_admission_and_application_message(tmp_path):
    pytest.importorskip("iroh")

    async def scenario():
        server_key = Ed25519PrivateKey.generate()
        client_key = Ed25519PrivateKey.generate()
        server_ledger = SovereignPeerLedger(tmp_path / "server" / "sovereign.sqlite3")
        client_ledger = SovereignPeerLedger(tmp_path / "client" / "sovereign.sqlite3")
        listener = IrohPeerListener(
            signing_key=server_key,
            format_registry=DEFAULT_REGISTRY,
            identity_path=tmp_path / "server" / "endpoint.key",
            relay_urls=[],
            ledger=server_ledger,
            capabilities=[],
            consent=True,
            basic_auto_admit=False,
        )
        ticket = await listener.start()
        try:
            adapter = IrohPeerTransportAdapter(
                local_peer_id="client-placeholder",
                signing_key=client_key,
                format_registry=DEFAULT_REGISTRY,
                identity_path=tmp_path / "client" / "endpoint.key",
                relay_urls=[],
            )
            result = await send_iroh_signed_application_message(
                adapter,
                {
                    "peer_id": listener.peer_id,
                    "endpoints": [{
                        "transport": "iroh",
                        "address": ticket,
                    }],
                },
                ledger=client_ledger,
                sequence=1,
                capability="federation.message",
                payload={"kind": "test.iroh.signed.heartbeat"},
                consent=True,
                basic_auto_admit=False,
                capabilities=[],
            )
            assert result["status"] == "SIGNED_RECEIPT_VERIFIED", result
            assert result["admission_status"] == "ADMITTED_SCOPED"
            assert result["membership_tier"] == "BASIC"
            assert result["remote_peer_id"] == listener.peer_id
            assert result["remote_endpoint_id"] == listener.endpoint_id
            assert client_ledger.admitted_peer_ids() == {listener.peer_id}
            assert server_ledger.admitted_peer_ids() == {result["local_peer_id"]}
            assert client_ledger.resolve_transport_identity(
                "iroh", result["remote_endpoint_id"],
            )["node_id"] == listener.peer_id
            assert client_ledger.resolve_transport_identity(
                "iroh", result["local_endpoint_id"],
            )["node_id"] == result["local_peer_id"]
            assert server_ledger.resolve_transport_identity(
                "iroh", result["remote_endpoint_id"],
            )["node_id"] == listener.peer_id
            assert server_ledger.resolve_transport_identity(
                "iroh", result["local_endpoint_id"],
            )["node_id"] == result["local_peer_id"]

            stable_endpoint_id = listener.endpoint_id
            stable_node_id = listener.peer_id
            client_node_id = result["local_peer_id"]
            await listener.close()
            listener = IrohPeerListener(
                signing_key=server_key,
                format_registry=DEFAULT_REGISTRY,
                identity_path=tmp_path / "server" / "endpoint.key",
                relay_urls=[],
                ledger=SovereignPeerLedger(tmp_path / "server" / "sovereign.sqlite3"),
                capabilities=[],
                consent=True,
                basic_auto_admit=False,
            )
            restarted_ticket = await listener.start()
            assert listener.endpoint_id == stable_endpoint_id
            assert client_node_id in server_ledger.admitted_peer_ids()
            recovered = await send_iroh_signed_application_message(
                adapter,
                {
                    "peer_id": listener.peer_id,
                    "endpoints": [{
                        "transport": "iroh",
                        "address": restarted_ticket,
                    }],
                },
                ledger=client_ledger,
                sequence=2,
                capability="federation.message",
                payload={"kind": "test.iroh.recovered.heartbeat"},
                consent=True,
                basic_auto_admit=False,
                capabilities=[],
            )
            assert recovered["status"] == "SIGNED_RECEIPT_VERIFIED", recovered
            assert recovered["local_peer_id"] == client_node_id
            assert recovered["remote_peer_id"] == stable_node_id
            assert recovered["remote_endpoint_id"] == stable_endpoint_id
        finally:
            await listener.close()

    trio.run(scenario)


def test_signed_transport_aliases_resolve_to_one_canonical_identity_without_admission(tmp_path):
    key = Ed25519PrivateKey.generate()
    public_raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    import hashlib

    node_id = hashlib.sha256(public_raw).hexdigest()[:16]
    iroh_binding = create_transport_identity_binding(
        key, transport_id="iroh", transport_peer_id="endpoint1independentendpoint",
        now=10_000,
    )
    libp2p_binding = create_transport_identity_binding(
        key, transport_id="libp2p", transport_peer_id="12D3KooWCanonicalPeerAlias",
        now=10_000,
    )
    ledger_path = tmp_path / "transport-aliases.sqlite3"
    ledger = SovereignPeerLedger(ledger_path)
    ledger.bind_transport_identity(iroh_binding, now=10_000)
    ledger.bind_transport_identity(libp2p_binding, now=10_000)

    iroh_alias = ledger.resolve_transport_identity(
        "iroh", "endpoint1independentendpoint", now=10_001,
    )
    libp2p_alias = ledger.resolve_transport_identity(
        "libp2p", "12D3KooWCanonicalPeerAlias", now=10_001,
    )
    assert iroh_alias["node_id"] == node_id
    assert libp2p_alias["node_id"] == node_id
    assert {item["transport_id"] for item in ledger.transport_identity_aliases(
        node_id, now=10_001,
    )} == {"iroh", "libp2p"}
    assert ledger.admitted_peer_ids(now=10_001) == set()

    reopened = SovereignPeerLedger(ledger_path)
    assert reopened.resolve_transport_identity(
        "iroh", "endpoint1independentendpoint", now=10_001,
    )["node_id"] == node_id
    assert reopened.resolve_transport_identity(
        "libp2p", "12D3KooWCanonicalPeerAlias", now=10_001,
    )["node_id"] == node_id
    assert reopened.resolve_transport_identity(
        "iroh", "endpoint1independentendpoint", now=96_400,
    ) is None

    with pytest.raises(ValueError, match="TRANSPORT_IDENTITY_BINDING_TRANSPORT_MISMATCH"):
        verify_transport_identity_binding(
            iroh_binding, expected_transport_id="libp2p", now=10_000,
        )

    conflicting_key = Ed25519PrivateKey.generate()
    conflicting = create_transport_identity_binding(
        conflicting_key, transport_id="iroh",
        transport_peer_id="endpoint1independentendpoint", now=10_001,
    )
    with pytest.raises(ValueError, match="TRANSPORT_IDENTITY_ALIAS_CONFLICT"):
        ledger.bind_transport_identity(conflicting, now=10_001)


def test_iroh_handshake_uses_explicit_signed_transport_binding():
    from omega.libp2p_federation import _hello, _verify_document

    key = Ed25519PrivateKey.generate()
    endpoint_id = "endpoint1signedtransportalias"
    document = _hello(
        key, endpoint_id, ["interop.negotiate"], "a" * 64,
        consent=False, transport_id="iroh",
    )
    verified = _verify_document(
        document, expected_peer_id=endpoint_id,
        expected_transport_id="iroh", require_consent=False,
    )
    assert verified["transport_id"] == "iroh"
    assert verified["transport_peer_id"] == endpoint_id
    assert verified["transport_binding"]["node_id"] == verified["node_id"]
    assert "libp2p_peer_id" not in document
