from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.interoperability import (
    DEFAULT_REGISTRY, INTEROP_PROTOCOL_ID, FormatAdapter,
    InteroperabilityRegistry, build_capability_manifest,
    _signed_manifest, _verify_signed_manifest, register_interoperability_protocol,
    create_signed_envelope, negotiate_capabilities, verify_signed_envelope,
    run_interoperability_negotiation_cycle,
)


def test_default_registry_exposes_machine_neutral_formats_and_libp2p():
    manifest = build_capability_manifest(DEFAULT_REGISTRY)
    assert INTEROP_PROTOCOL_ID in manifest["protocols"]
    assert "libp2p" in manifest["transports"]
    assert {"application/json", "application/octet-stream"} <= set(manifest["media_types"])


def test_format_adapters_round_trip_json_text_and_binary():
    assert DEFAULT_REGISTRY.decode(
        "application/json", DEFAULT_REGISTRY.encode("application/json", {"a": 1})
    ) == {"a": 1}
    assert DEFAULT_REGISTRY.decode(
        "text/plain; charset=utf-8",
        DEFAULT_REGISTRY.encode("text/plain; charset=utf-8", "hola"),
    ) == "hola"
    assert DEFAULT_REGISTRY.decode(
        "application/octet-stream",
        DEFAULT_REGISTRY.encode("application/octet-stream", b"\x00\xff"),
    ) == b"\x00\xff"


def test_adapter_registry_is_extensible_without_central_service():
    registry = InteroperabilityRegistry()
    registry.register_format(FormatAdapter("application/x-example", bytes, bytes))
    registry.register_protocol("/example/1.0.0")
    registry.register_transport("example-transport")
    assert registry.formats == ("application/x-example",)
    assert registry.protocols == ("/example/1.0.0",)
    assert registry.transports == ("example-transport",)


def test_negotiation_uses_only_mutually_supported_capabilities():
    local = {"protocols": ["p1", "p2"], "transports": ["tcp"], "media_types": ["json", "xml"]}
    remote = {"protocols": ["p2", "p3"], "transports": ["quic"], "media_types": ["json"]}
    assert negotiate_capabilities(local, remote) == {
        "protocols": ["p2"], "transports": [], "media_types": ["json"]
    }


def test_signed_envelope_verifies_identity_integrity_and_expiry():
    key = Ed25519PrivateKey.generate()
    envelope = create_signed_envelope(
        key, sender_peer_id="peer-a", recipient_peer_id="peer-b",
        capability="message.exchange", media_type="application/json",
        payload=b'{"hello":"world"}', sequence=1, created_at=1000,
    )
    verified = verify_signed_envelope(
        envelope, key.public_key(), expected_sender="peer-a",
        expected_recipient="peer-b", now=1001,
    )
    assert verified["payload"] == b'{"hello":"world"}'
    with pytest.raises(ValueError, match="INTEROP_PAYLOAD_DIGEST_INVALID"):
        altered = dict(envelope, payload_b64="e30=")
        verify_signed_envelope(
            altered, key.public_key(), expected_sender="peer-a",
            expected_recipient="peer-b", now=1001,
        )
    with pytest.raises(ValueError, match="INTEROP_ENVELOPE_EXPIRED"):
        verify_signed_envelope(
            envelope, key.public_key(), expected_sender="peer-a",
            expected_recipient="peer-b", now=2000,
        )


def test_unregistered_formats_and_oversized_payloads_are_rejected():
    with pytest.raises(ValueError, match="INTEROP_FORMAT_NOT_SUPPORTED"):
        DEFAULT_REGISTRY.encode("application/unknown", b"data")
    with pytest.raises(ValueError, match="INTEROP_PAYLOAD_SIZE_INVALID"):
        DEFAULT_REGISTRY.encode("application/octet-stream", b"x" * 1_048_577)


def test_signed_manifest_binds_peer_identity_and_capability_document():
    key = Ed25519PrivateKey.generate()
    manifest = build_capability_manifest(DEFAULT_REGISTRY)
    signed = _signed_manifest(
        key, sender_peer_id="peer-a", recipient_peer_id="peer-b",
        manifest=manifest,
    )
    verified = _verify_signed_manifest(
        signed, key.public_key().public_bytes_raw().hex(),
        expected_sender="peer-a", expected_recipient="peer-b",
    )
    assert verified == manifest
    tampered = dict(signed)
    tampered["recipient_peer_id"] = "peer-c"
    with pytest.raises(ValueError, match="INTEROP_MANIFEST_PEER_BINDING_INVALID"):
        _verify_signed_manifest(
            tampered, key.public_key().public_bytes_raw().hex(),
            expected_sender="peer-a", expected_recipient="peer-b",
        )


def test_interoperability_protocol_registers_on_existing_libp2p_host():
    class Host:
        def __init__(self):
            self.handlers = {}

        def get_id(self):
            return "local-peer"

        def set_stream_handler(self, protocol, handler):
            self.handlers[protocol] = handler

    host = Host()
    register_interoperability_protocol(host, Ed25519PrivateKey.generate(), consent=True)
    assert INTEROP_PROTOCOL_ID in host.handlers
    assert callable(host.handlers[INTEROP_PROTOCOL_ID])


def test_interoperability_cycle_is_bounded_and_isolates_peer_failures():
    import asyncio

    async def negotiate(peer):
        if peer == "peer-b":
            raise ValueError("REMOTE_PROFILE_UNSUPPORTED")
        return {
            "status": "SIGNED_INTEROPERABILITY_NEGOTIATION_VERIFIED",
            "agreed": {"media_types": ["application/json"]},
        }

    result = asyncio.run(run_interoperability_negotiation_cycle(
        ["peer-a", "peer-b", "peer-c"],
        negotiate=negotiate, consent=True, limit=2,
    ))
    assert result["status"] == "PARTIAL"
    assert result["attempted"] == 2
    assert result["verified"] == 1
    assert result["failed"] == 1
    assert result["results"][1]["reason"] == "REMOTE_PROFILE_UNSUPPORTED"


def test_interoperability_cycle_never_contacts_peers_without_local_consent():
    import asyncio

    async def forbidden(_peer):
        raise AssertionError("peer must not be contacted")

    result = asyncio.run(run_interoperability_negotiation_cycle(
        ["peer-a"], negotiate=forbidden, consent=False,
    ))
    assert result == {
        "status": "DISABLED_LOCAL_CONSENT_REQUIRED",
        "attempted": 0, "verified": 0, "failed": 0, "results": [],
    }


def test_signed_negotiation_manifest_requires_explicit_response_schema():
    key = Ed25519PrivateKey.generate()
    public_key = key.public_key().public_bytes_raw().hex()
    negotiation = {
        "schema": "IAOGPT_INTEROP_NEGOTIATION_V1",
        "local": build_capability_manifest(DEFAULT_REGISTRY),
        "remote": build_capability_manifest(DEFAULT_REGISTRY),
        "agreed": {"protocols": [], "transports": [], "media_types": []},
    }
    signed = _signed_manifest(
        key, sender_peer_id="peer-b", recipient_peer_id="peer-a",
        manifest=negotiation,
    )
    with pytest.raises(ValueError, match="INTEROP_MANIFEST_SCHEMA_INVALID"):
        _verify_signed_manifest(
            signed, public_key, expected_sender="peer-b",
            expected_recipient="peer-a",
        )
    verified = _verify_signed_manifest(
        signed, public_key, expected_sender="peer-b",
        expected_recipient="peer-a",
        expected_manifest_schema="IAOGPT_INTEROP_NEGOTIATION_V1",
    )
    assert verified == negotiation


