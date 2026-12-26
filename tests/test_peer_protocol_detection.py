from __future__ import annotations

import pytest

from omega.peer_protocol_detection import (
    build_adaptive_bridge_plan, detect_peer_wire_profile,
)


def test_detects_jsonrpc2_without_assuming_remote_programming_language():
    profile = detect_peer_wire_profile(
        b'{"jsonrpc":"2.0","method":"federation.publish","params":{"topic":"x"}}',
        content_type="application/json",
    )
    assert profile["wire_format"] == "jsonrpc2"
    assert profile["jsonrpc_method"] == "federation.publish"
    assert profile["programming_language"]["value"] is None
    assert profile["membership_granted"] is False


def test_detects_http_and_trusted_negotiated_protocol_metadata():
    profile = detect_peer_wire_profile(
        b"POST /rpc HTTP/1.1\r\nHost: peer.example\r\n\r\n{\"jsonrpc\":\"2.0\",\"method\":\"publish\",\"params\":{}}",
        content_type="application/json",
        alpn_protocol="h2",
        negotiated_protocols=["/example/rpc/1.0.0"],
    )
    assert profile["transport"] == "http"
    assert profile["http"]["method"] == "POST"
    assert profile["wire_format"] == "jsonrpc2"
    assert profile["alpn"] == "h2"
    assert profile["negotiated_protocols"] == ["/example/rpc/1.0.0"]


def test_classifies_xml_cbor_protobuf_and_opaque_binary_without_parsing_them():
    assert detect_peer_wire_profile(b"<root/>")["wire_format"] == "xml"
    assert detect_peer_wire_profile(bytes([0]), content_type="application/cbor")["wire_format"] == "cbor"
    assert detect_peer_wire_profile(bytes([0]), content_type="application/protobuf")["wire_format"] == "protobuf"
    assert detect_peer_wire_profile(bytes([255]))["wire_format"] == "opaque-binary"


def test_rejects_oversized_or_malformed_probe_metadata():
    with pytest.raises(ValueError, match="PEER_PROFILE_PROBE_INVALID"):
        detect_peer_wire_profile(b"x" * 65537)
    with pytest.raises(ValueError, match="PEER_PROFILE_ALPN_INVALID"):
        detect_peer_wire_profile(b"{}", alpn_protocol="bad alpn")


def test_only_known_formats_can_create_bridge_and_mapping_is_explicit():
    profile = detect_peer_wire_profile(
        b'{"jsonrpc":"2.0","method":"federation.publish","params":{"topic":"x"}}'
    )
    plan = build_adaptive_bridge_plan(
        profile,
        peer_message_type="federation.publish",
        iaogpt_capability="federation.message",
        field_map={"topic": "channel"},
        required_peer_fields=["topic"],
        allowed_peer_fields=["topic"],
    )
    assert plan["peer_protocol"] == "jsonrpc2"
    assert plan["field_map"] == {"topic": "channel"}

    unsupported = detect_peer_wire_profile(b"<rpc/>")
    with pytest.raises(ValueError, match="PEER_PROFILE_NO_SUPPORTED_ADAPTER"):
        build_adaptive_bridge_plan(
            unsupported,
            peer_message_type="rpc.call",
            iaogpt_capability="federation.message",
            field_map={"method": "method"},
        )


def test_protocol_detection_never_grants_membership_or_capabilities():
    profile = detect_peer_wire_profile(
        b'{"jsonrpc":"2.0","method":"hello","params":{}}'
    )
    assert profile["membership_granted"] is False
    assert profile["capabilities_granted"] == []
    assert profile["remote_code_executed"] is False
