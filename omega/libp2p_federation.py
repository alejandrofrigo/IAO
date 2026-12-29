"""Native IAO federation protocol over authenticated libp2p streams.

Discovery is not trust. This protocol authenticates the libp2p transport peer,
binds an Ed25519 IAO identity to that peer, exchanges signed consent and a
bounded capability manifest, and exposes a narrow optional reasoning callback.
It never executes code supplied by a remote peer.
"""
from __future__ import annotations

import inspect
import hashlib
import base64
import ipaddress
import os
import json
import re
import secrets
import time
from pathlib import Path
from typing import Any, Awaitable, Callable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

PROTOCOL_ID = "/iao/federation/1.0.0"
DOMAIN = b"IAOGPT_LIBP2P_FEDERATION_V1\x00"
EDGE_REVOCATION_DOMAIN = b"IAOGPT_EDGE_RESOURCE_REVOCATION_V1\x00"
EDGE_REVOCATION_RECEIPT_DOMAIN = b"IAOGPT_EDGE_RESOURCE_REVOCATION_RECEIPT_V1\x00"
MAX_FRAME = 1024 * 1024
MAX_CLOCK_SKEW = 180
PROMOTION_DOMAIN = b"IAOGPT_PEER_RELEASE_ATTESTATION_V1\x00"
PROMOTION_ATTESTATION_SCHEMA = "IAOGPT_PEER_RELEASE_ATTESTATION_V1"
PROMOTION_CAPABILITY = "federation.release.attest"
DISCOVERY_EVIDENCE_CAPABILITY = "federation.discovery.evidence"
DISCOVERY_EVIDENCE_DOMAIN = b"IAOGPT_DISCOVERY_EVIDENCE_GOSSIP_V1\x00"
MAX_DISCOVERY_EVIDENCE = 16
MAX_CAPABILITIES = 128
CAPABILITY_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,95}$")
REASONING_CAPABILITIES = frozenset({
    "llm.reasoning",
    "llm.openai_compatible.chat_completions",
})
ReasoningHandler = Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]



def is_public_dialable_multiaddr(value: Any, *, expected_peer_id: str | None = None) -> bool:
    """Validate a public peer-address candidate across libp2p transports.

    Peer reports carry the PeerId separately, so the terminal /p2p component is
    optional here (the dialer appends it before connecting). If present, it must
    be the final component and match expected_peer_id. This is candidate
    validation, not a claim that a transport is installed or reachable.
    """
    if (not isinstance(value, str) or not 1 <= len(value) <= 512
            or value != value.strip()
            or any(ch.isspace() or ord(ch) < 32 for ch in value)):
        return False
    if not value.startswith("/") or value.endswith("/") or "//" in value:
        return False
    parts = value[1:].split("/")
    if len(parts) < 2 or any(not atom for atom in parts):
        return False

    if "p2p" in parts:
        peer_index = len(parts) - 2
        if parts[peer_index] != "p2p" or not parts[peer_index + 1]:
            return False
        if expected_peer_id is not None and parts[peer_index + 1] != expected_peer_id:
            return False
        parts = parts[:-2]
    host_protocol, host = parts[0], parts[1]
    if host_protocol in {"ip4", "ip6"}:
        if len(parts) < 4:
            return False
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return False
        if not address.is_global:
            return False
    elif host_protocol in {"dns", "dns4", "dns6", "dnsaddr"}:
        if len(parts) < 4:
            return False
        hostname = host.lower().rstrip(".")
        labels = hostname.split(".")
        if (len(labels) < 2 or any(not label for label in labels)
                or hostname in {"localhost", "internal"}
                or any(label in {"internal", "local", "localhost", "lan", "test"}
                       for label in labels)):
            return False
    elif host_protocol == "onion3":
        if len(parts) != 2:
            return False
        onion_host, separator, onion_port = host.partition(":")
        if (not separator or len(onion_host) != 56
                or not re.fullmatch(r"[a-z2-7]{56}", onion_host)
                or not onion_port.isdigit()
                or not 1 <= int(onion_port) <= 65535):
            return False
    else:
        return False

    if host_protocol == "onion3":
        return True
    allowed = {"tcp", "udp", "quic", "quic-v1", "tls", "ws", "wss",
               "http", "https", "webrtc-direct", "p2p-circuit", "sni",
               "certhash", "webtransport"}
    return any(atom in allowed for atom in parts[2:])

def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _node_identity(key: Ed25519PrivateKey) -> tuple[str, str]:
    import hashlib
    raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()[:16], raw.hex()


def _peer_text(peer: Any) -> str:
    if hasattr(peer, "to_string"):
        return str(peer.to_string())
    return str(peer)


def _validated_capabilities(values: Any) -> list[str]:
    if (not isinstance(values, (list, tuple)) or len(values) > MAX_CAPABILITIES
            or any(not isinstance(item, str) or not CAPABILITY_RE.fullmatch(item)
                   for item in values)):
        raise ValueError("P2P_CAPABILITY_MANIFEST_INVALID")
    return sorted(set(values))


def _sign_document(key: Ed25519PrivateKey, document: dict[str, Any]) -> dict[str, Any]:
    signed = dict(document)
    signed["signature"] = key.sign(DOMAIN + _canonical(document)).hex()
    return signed


def create_edge_revocation(
    key: Ed25519PrivateKey, *, request_id: str | None = None,
    now: int | None = None, nonce: str | None = None,
) -> dict[str, Any]:
    """Create an owner-signed, idempotent request to revoke this edge node."""
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    document = {
        "schema": "iaogpt-edge-resource-revocation",
        "version": 1,
        "node_id": hashlib.sha256(public).hexdigest(),
        "public_key": public.hex(),
        "request_id": secrets.token_hex(16) if request_id is None else request_id,
        "issued_at": int(time.time()) if now is None else int(now),
        "nonce": secrets.token_hex(32) if nonce is None else nonce,
    }
    if not isinstance(document["request_id"], str) or not re.fullmatch(r"[0-9a-f]{32}", document["request_id"]):
        raise ValueError("EDGE_REVOCATION_REQUEST_ID_INVALID")
    if not isinstance(document["nonce"], str) or not re.fullmatch(r"[0-9a-f]{64}", document["nonce"]):
        raise ValueError("EDGE_REVOCATION_NONCE_INVALID")
    document["signature"] = key.sign(
        EDGE_REVOCATION_DOMAIN + _canonical(document)
    ).hex()
    return document


def verify_edge_revocation(
    document: Any, *, expected_public_key: str, now: int | None = None,
) -> dict[str, Any]:
    """Verify that the authenticated edge owner signed a fresh revocation."""
    required = {"schema", "version", "node_id", "public_key", "request_id",
                "issued_at", "nonce", "signature"}
    if not isinstance(document, dict) or set(document) != required:
        raise ValueError("EDGE_REVOCATION_DOCUMENT_INVALID")
    try:
        public = bytes.fromhex(document["public_key"])
        signature = bytes.fromhex(document["signature"])
        if len(public) != 32 or document["public_key"] != expected_public_key:
            raise ValueError("EDGE_REVOCATION_IDENTITY_MISMATCH")
        Ed25519PublicKey.from_public_bytes(public).verify(
            signature,
            EDGE_REVOCATION_DOMAIN + _canonical(
                {k: v for k, v in document.items() if k != "signature"}
            ),
        )
    except Exception as exc:
        raise ValueError("EDGE_REVOCATION_SIGNATURE_INVALID") from exc
    current = int(time.time()) if now is None else int(now)
    if (
        document["schema"] != "iaogpt-edge-resource-revocation"
        or isinstance(document["version"], bool)
        or not isinstance(document["version"], int)
        or document["version"] != 1
        or document["node_id"] != hashlib.sha256(public).hexdigest()
        or not isinstance(document["issued_at"], int)
        or isinstance(document["issued_at"], bool)
        or abs(current - document["issued_at"]) > MAX_CLOCK_SKEW
        or not isinstance(document["request_id"], str)
        or not re.fullmatch(r"[0-9a-f]{32}", document["request_id"])
        or not isinstance(document["nonce"], str)
        or not re.fullmatch(r"[0-9a-f]{64}", document["nonce"])
    ):
        raise ValueError("EDGE_REVOCATION_BINDING_INVALID")
    return {"ok": True, "node_id": document["node_id"],
            "request_id": document["request_id"]}


def _create_revocation_receipt(
    key: Ed25519PrivateKey, *, subject_node_id: str, request_id: str,
) -> dict[str, Any]:
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    receipt = {
        "schema": "iaogpt-edge-resource-revocation-receipt",
        "version": 1,
        "issuer_node_id": hashlib.sha256(public).hexdigest()[:16],
        "issuer_public_key": public.hex(),
        "subject_node_id": subject_node_id,
        "request_id": request_id,
        "status": "REVOKED",
        "issued_at": int(time.time()),
        "receipt_nonce": secrets.token_hex(32),
    }
    receipt["signature"] = key.sign(
        EDGE_REVOCATION_RECEIPT_DOMAIN + _canonical(receipt)
    ).hex()
    return receipt


def verify_edge_revocation_receipt(
    receipt: Any, *, expected_issuer_node_id: str,
    expected_subject_node_id: str, expected_request_id: str,
    now: int | None = None,
) -> dict[str, Any]:
    required = {"schema", "version", "issuer_node_id", "issuer_public_key",
                "subject_node_id", "request_id", "status", "issued_at",
                "receipt_nonce", "signature"}
    if not isinstance(receipt, dict) or set(receipt) != required:
        raise ValueError("EDGE_REVOCATION_RECEIPT_INVALID")
    try:
        public = bytes.fromhex(receipt["issuer_public_key"])
        if len(public) != 32:
            raise ValueError("EDGE_REVOCATION_RECEIPT_INVALID")
        Ed25519PublicKey.from_public_bytes(public).verify(
            bytes.fromhex(receipt["signature"]),
            EDGE_REVOCATION_RECEIPT_DOMAIN + _canonical(
                {k: v for k, v in receipt.items() if k != "signature"}
            ),
        )
    except Exception as exc:
        raise ValueError("EDGE_REVOCATION_RECEIPT_SIGNATURE_INVALID") from exc
    current = int(time.time()) if now is None else int(now)
    issuer_id = hashlib.sha256(public).hexdigest()[:16]
    if (
        receipt["schema"] != "iaogpt-edge-resource-revocation-receipt"
        or isinstance(receipt["version"], bool)
        or not isinstance(receipt["version"], int)
        or receipt["version"] != 1
        or issuer_id != receipt["issuer_node_id"]
        or issuer_id != expected_issuer_node_id
        or receipt["subject_node_id"] != expected_subject_node_id
        or receipt["request_id"] != expected_request_id
        or receipt["status"] != "REVOKED"
        or not isinstance(receipt["issued_at"], int)
        or isinstance(receipt["issued_at"], bool)
        or abs(current - receipt["issued_at"]) > MAX_CLOCK_SKEW
        or not isinstance(receipt["receipt_nonce"], str)
        or not re.fullmatch(r"[0-9a-f]{64}", receipt["receipt_nonce"])
    ):
        raise ValueError("EDGE_REVOCATION_RECEIPT_BINDING_INVALID")
    return {"ok": True, "status": "REVOKED",
            "issuer_node_id": issuer_id, "subject_node_id": expected_subject_node_id}


def _verify_document(
    document: Any,
    *,
    expected_peer_id: str | None = None,
    expected_transport_id: str = "libp2p",
    expected_challenge: str | None = None,
    require_consent: bool = True,
) -> dict[str, Any]:
    if not isinstance(document, dict) or len(_canonical(document)) > MAX_FRAME:
        raise ValueError("P2P_HANDSHAKE_DOCUMENT_INVALID")
    signature = document.get("signature")
    public_hex = document.get("public_key")
    if not isinstance(signature, str) or not isinstance(public_hex, str):
        raise ValueError("P2P_HANDSHAKE_SIGNATURE_MISSING")
    try:
        public_raw = bytes.fromhex(public_hex)
        if len(public_raw) != 32:
            raise ValueError("P2P_PUBLIC_KEY_INVALID")
        key = Ed25519PublicKey.from_public_bytes(public_raw)
        unsigned = {k: v for k, v in document.items() if k != "signature"}
        key.verify(bytes.fromhex(signature), DOMAIN + _canonical(unsigned))
    except Exception as exc:
        raise ValueError("P2P_HANDSHAKE_SIGNATURE_INVALID") from exc

    import hashlib
    node_id = hashlib.sha256(public_raw).hexdigest()[:16]
    if document.get("node_id") != node_id:
        raise ValueError("P2P_NODE_ID_KEY_MISMATCH")
    transport_id = document.get("transport_id", "libp2p")
    transport_peer_id = document.get(
        "transport_peer_id", document.get("libp2p_peer_id")
    )
    if transport_id != expected_transport_id:
        raise ValueError("P2P_TRANSPORT_TYPE_MISMATCH")
    if (not isinstance(transport_peer_id, str)
            or not 1 <= len(transport_peer_id) <= 512
            or any(ord(char) < 33 or ord(char) > 126 for char in transport_peer_id)):
        raise ValueError("P2P_TRANSPORT_IDENTITY_INVALID")
    if expected_peer_id is not None and transport_peer_id != expected_peer_id:
        raise ValueError("P2P_TRANSPORT_IDENTITY_MISMATCH")
    if transport_id == "libp2p" and document.get("libp2p_peer_id") != transport_peer_id:
        raise ValueError("P2P_LIBP2P_IDENTITY_BINDING_INVALID")
    if expected_challenge is not None and document.get("challenge") != expected_challenge:
        raise ValueError("P2P_CHALLENGE_MISMATCH")
    if document.get("protocol") != "iaogpt-federation" or document.get("version") != 1:
        raise ValueError("P2P_PROTOCOL_VERSION_UNSUPPORTED")
    consent = document.get("consent")
    if not isinstance(consent, bool):
        raise ValueError("P2P_HANDSHAKE_CONSENT_INVALID")
    if require_consent and consent is not True:
        raise ValueError("P2P_REMOTE_CONSENT_MISSING")
    timestamp = document.get("timestamp")
    if (isinstance(timestamp, bool) or not isinstance(timestamp, (int, float))
            or abs(time.time() - float(timestamp)) > MAX_CLOCK_SKEW):
        raise ValueError("P2P_HANDSHAKE_TIMESTAMP_INVALID")
    nonce = document.get("nonce")
    if not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{64}", nonce):
        raise ValueError("P2P_HANDSHAKE_NONCE_INVALID")
    binding = document.get("transport_binding")
    verified_binding = None
    if binding is not None:
        from omega.transport_identity_binding import verify_transport_identity_binding

        verified_binding = verify_transport_identity_binding(
            binding,
            expected_transport_id=transport_id,
            expected_transport_peer_id=transport_peer_id,
            now=int(float(timestamp)),
        )
        if (verified_binding["node_id"] != node_id
                or verified_binding["public_key"] != public_hex):
            raise ValueError("P2P_TRANSPORT_BINDING_KEY_MISMATCH")
    elif transport_id != "libp2p":
        raise ValueError("P2P_SIGNED_TRANSPORT_BINDING_REQUIRED")
    capabilities = _validated_capabilities(document.get("capabilities"))
    return {
        "node_id": node_id,
        "public_key": public_hex,
        "libp2p_peer_id": document.get("libp2p_peer_id"),
        "transport_id": transport_id,
        "transport_peer_id": transport_peer_id,
        "transport_binding": binding,
        "transport_binding_verified": verified_binding,
        "capabilities": capabilities,
        "consent": consent,
        "verified": True,
        "transport": transport_id,
        "protocol": PROTOCOL_ID,
        "lease_seconds": min(max(int(document.get("lease_seconds", 300)), 60), 86400),
    }


async def _read_exact(stream: Any, count: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < count:
        part = await stream.read(count - len(chunks))
        if not part:
            raise ValueError("P2P_STREAM_EOF")
        chunks.extend(part)
        if len(chunks) > MAX_FRAME + 4:
            raise ValueError("P2P_FRAME_TOO_LARGE")
    return bytes(chunks)


async def _read_frame(stream: Any) -> dict[str, Any]:
    prefix = await _read_exact(stream, 4)
    size = int.from_bytes(prefix, "big")
    if not 1 <= size <= MAX_FRAME:
        raise ValueError("P2P_FRAME_SIZE_INVALID")
    raw = await _read_exact(stream, size)
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("P2P_FRAME_NOT_OBJECT")
    return value


async def _write_frame(stream: Any, value: dict[str, Any]) -> None:
    raw = _canonical(value)
    if not 1 <= len(raw) <= MAX_FRAME:
        raise ValueError("P2P_FRAME_SIZE_INVALID")
    await stream.write(len(raw).to_bytes(4, "big") + raw)


def _hello(
    key: Ed25519PrivateKey,
    libp2p_peer_id: str,
    capabilities: list[str],
    nonce: str,
    *,
    challenge: str | None = None,
    consent: bool = True,
    transport_id: str = "libp2p",
) -> dict[str, Any]:
    from omega.transport_identity_binding import create_transport_identity_binding

    node_id, public_key = _node_identity(key)
    timestamp = time.time()
    binding = create_transport_identity_binding(
        key, transport_id=transport_id, transport_peer_id=libp2p_peer_id,
        now=int(timestamp),
    )
    document = {
        "protocol": "iaogpt-federation",
        "version": 1,
        "node_id": node_id,
        "public_key": public_key,
        "transport_id": transport_id,
        "transport_peer_id": libp2p_peer_id,
        "transport_binding": binding,
        "nonce": nonce,
        "timestamp": timestamp,
        "consent": consent is True,
        "capabilities": _validated_capabilities(capabilities),
        "lease_seconds": 3600,
    }
    if transport_id == "libp2p":
        document["libp2p_peer_id"] = libp2p_peer_id
    if challenge is not None:
        document["challenge"] = challenge
    return _sign_document(key, document)


async def open_verified_stream(host: Any, peer_id: Any, key: Ed25519PrivateKey,
                               capabilities: list[str], *, consent: bool = False) -> tuple[Any, dict[str, Any]]:
    """Open native stream and mutually verify signed identities and consent."""
    if consent is not True:
        raise ValueError("P2P_LOCAL_CONSENT_REQUIRED")
    stream = await host.new_stream(peer_id, [PROTOCOL_ID])
    try:
        local_peer_id = _peer_text(host.get_id())
        nonce = secrets.token_hex(32)
        await _write_frame(stream, _hello(
            key, local_peer_id, capabilities, nonce, consent=True,
        ))
        response = await _read_frame(stream)
        remote_transport_id = _peer_text(stream.muxed_conn.peer_id)
        attestation = _verify_document(
            response, expected_peer_id=remote_transport_id,
            expected_challenge=nonce,
        )
        expected = _peer_text(peer_id)
        if remote_transport_id != expected:
            raise ValueError("P2P_DIALED_PEER_ID_MISMATCH")
        attestation["negotiated_capabilities"] = sorted(
            set(capabilities) & set(attestation["capabilities"])
        )
        return stream, attestation
    except Exception:
        try:
            await stream.reset()
        except Exception:
            pass
        raise




def _validate_promotion_attestation(attestation: Any, remote: dict[str, Any]) -> dict[str, Any]:
    """Bind a signed release attestation to the authenticated remote IAO identity."""
    import base64
    import hashlib
    import math
    if not isinstance(attestation, dict) or len(_canonical(attestation)) > 96_000:
        raise ValueError("P2P_PROMOTION_ATTESTATION_INVALID")
    body = {key: value for key, value in attestation.items() if key != "signature"}
    public_hex = body.get("public_key")
    signature = attestation.get("signature")
    peer_id = body.get("node_id")
    if (body.get("schema") != PROMOTION_ATTESTATION_SCHEMA
            or peer_id != remote.get("node_id")
            or public_hex != remote.get("public_key")
            or body.get("decision") != "APPROVE"
            or body.get("qualification") != "ISOLATED_TESTS_PASSED"
            or not isinstance(body.get("manifest_digest"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", body["manifest_digest"])
            or not isinstance(body.get("test_result_digest"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", body["test_result_digest"])
            or not isinstance(body.get("test_suite"), str)
            or not body["test_suite"] or len(body["test_suite"]) > 160
            or not isinstance(body.get("issued_at"), (int, float))
            or isinstance(body.get("issued_at"), bool)
            or not math.isfinite(float(body["issued_at"]))
            or abs(time.time() - float(body["issued_at"])) > 900
            or not isinstance(body.get("nonce"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", body["nonce"])
            or not isinstance(signature, str)):
        raise ValueError("P2P_PROMOTION_ATTESTATION_BINDING_INVALID")
    try:
        public_raw = bytes.fromhex(public_hex)
        if hashlib.sha256(public_raw).hexdigest()[:16] != peer_id:
            raise ValueError("P2P_PROMOTION_IDENTITY_MISMATCH")
        from omega.peer_promotion import PeerPromotionCoordinator
        receipt = PeerPromotionCoordinator.verify_test_receipt(
            body.get("test_receipt"),
            expected_manifest_digest=body["manifest_digest"],
            trusted_public_key=public_raw,
            expected_node_id=peer_id,
        )
        if (receipt["result_digest"] != body["test_result_digest"]
                or receipt["suite"] != body["test_suite"]):
            raise ValueError("P2P_PROMOTION_RECEIPT_ATTESTATION_MISMATCH")
        Ed25519PublicKey.from_public_bytes(public_raw).verify(
            base64.b64decode(signature, validate=True),
            PROMOTION_DOMAIN + _canonical(body),
        )
    except Exception as exc:
        raise ValueError("P2P_PROMOTION_SIGNATURE_INVALID") from exc
    return body


def _verify_transition_gossip_document(document: Any, remote: dict[str, Any]) -> dict[str, Any]:
    required = {"type", "sender_node_id", "sender_public_key", "issued_at",
                "nonce", "certificate", "signature"}
    if not isinstance(document, dict) or set(document) != required:
        raise ValueError("P2P_TRANSITION_GOSSIP_DOCUMENT_INVALID")
    body = {k: v for k, v in document.items() if k != "signature"}
    if (body["type"] != "federation.transition.gossip"
            or body["sender_node_id"] != remote.get("node_id")
            or body["sender_public_key"] != remote.get("public_key")
            or not isinstance(body["issued_at"], (int, float))
            or isinstance(body["issued_at"], bool)
            or abs(time.time() - float(body["issued_at"])) > MAX_CLOCK_SKEW
            or not isinstance(body["nonce"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", body["nonce"])
            or not isinstance(body["certificate"], dict)
            or not isinstance(document["signature"], str)):
        raise ValueError("P2P_TRANSITION_GOSSIP_BINDING_INVALID")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(body["sender_public_key"])).verify(
            bytes.fromhex(document["signature"]), DOMAIN + _canonical(body),
        )
    except Exception as exc:
        raise ValueError("P2P_TRANSITION_GOSSIP_SIGNATURE_INVALID") from exc
    return body


def _verify_discovery_evidence_gossip(document: Any, remote: dict[str, Any]) -> list[dict[str, Any]]:
    """Verify peer-signed DHT observations; these remain untrusted discoveries."""
    required = {"type", "sender_node_id", "sender_public_key", "issued_at", "nonce", "records", "signature"}
    if not isinstance(document, dict) or set(document) != required:
        raise ValueError("P2P_DISCOVERY_EVIDENCE_DOCUMENT_INVALID")
    body = {k: v for k, v in document.items() if k != "signature"}
    if (body["type"] != "federation.discovery.evidence"
            or body["sender_node_id"] != remote.get("node_id")
            or body["sender_public_key"] != remote.get("public_key")
            or not isinstance(body["issued_at"], (int, float))
            or isinstance(body["issued_at"], bool)
            or abs(time.time() - float(body["issued_at"])) > MAX_CLOCK_SKEW
            or not isinstance(body["nonce"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", body["nonce"])
            or not isinstance(body["records"], list)
            or len(body["records"]) > MAX_DISCOVERY_EVIDENCE
            or not isinstance(document["signature"], str)):
        raise ValueError("P2P_DISCOVERY_EVIDENCE_BINDING_INVALID")
    try:
        public = bytes.fromhex(body["sender_public_key"])
        if len(public) != 32 or hashlib.sha256(public).hexdigest()[:16] != body["sender_node_id"]:
            raise ValueError("P2P_DISCOVERY_EVIDENCE_IDENTITY_INVALID")
        Ed25519PublicKey.from_public_bytes(public).verify(
            bytes.fromhex(document["signature"]),
            DISCOVERY_EVIDENCE_DOMAIN + _canonical(body),
        )
    except Exception as exc:
        raise ValueError("P2P_DISCOVERY_EVIDENCE_SIGNATURE_INVALID") from exc
    clean = []
    for record in body["records"]:
        if not isinstance(record, dict):
            continue
        peer_id, addresses = record.get("peer_id"), record.get("multiaddrs")
        if (not isinstance(peer_id, str) or not 20 <= len(peer_id) <= 120
                or not isinstance(addresses, list) or len(addresses) > 16):
            continue
        valid = [addr for addr in addresses
                 if is_public_dialable_multiaddr(addr, expected_peer_id=peer_id)]
        if valid:
            clean.append({"peer_id": peer_id, "multiaddrs": valid[:16],
                          "source": "gossip:" + body["sender_node_id"]})
    return clean


def make_stream_handler(host: Any, key: Ed25519PrivateKey,
                        capabilities: list[str], *, consent: bool = False,
                        reasoning_handler: ReasoningHandler | None = None,
                        admission_registry: Any | None = None,
                        replication_registry: Any | None = None,
                        promotion_inbox: str | Path | None = None,
                        install_grant_store: Any | None = None,
                        install_state_dir: str | Path | None = None,
                        transition_ledger: Any | None = None,
                        evidence_inbox: Any | None = None,
                        sovereign_ledger: Any | None = None):
    """Build the inbound handler; callers register it with host.set_stream_handler."""
    local_capabilities = _validated_capabilities(capabilities)

    async def handle(stream: Any) -> None:
        import trio
        try:
            with trio.fail_after(10):
                remote_transport_id = _peer_text(stream.muxed_conn.peer_id)
                hello = await _read_frame(stream)
                remote = _verify_document(hello, expected_peer_id=remote_transport_id)
            if consent is not True:
                await _write_frame(stream, {"type": "error", "code": "LOCAL_CONSENT_DISABLED"})
                return
            nonce = secrets.token_hex(32)
            local_peer_id = _peer_text(host.get_id())
            negotiated = sorted(set(local_capabilities) & set(remote["capabilities"]))
            await _write_frame(stream, _hello(
                key, local_peer_id, local_capabilities, nonce,
                challenge=hello["nonce"], consent=True,
            ))
            # A reasoning task is a separate, bounded frame and only runs
            # through the explicitly supplied local handler.
            try:
                with trio.fail_after(10):
                    request = await _read_frame(stream)
            except ValueError as exc:
                if str(exc) == "P2P_STREAM_EOF":
                    return
                raise
            if request.get("type") == "federation.discovery.evidence":
                if (DISCOVERY_EVIDENCE_CAPABILITY not in negotiated
                        or DISCOVERY_EVIDENCE_CAPABILITY not in local_capabilities
                        or evidence_inbox is None):
                    await _write_frame(stream, {"type": "error", "code": "P2P_DISCOVERY_EVIDENCE_UNAVAILABLE"})
                    return
                records = _verify_discovery_evidence_gossip(request, remote)
                accepted = evidence_inbox.observe(records)
                node_id, public_key = _node_identity(key)
                acknowledgement = _sign_document(key, {
                    "type": "federation.discovery.evidence.ack",
                    "accepted": accepted,
                    "node_id": node_id,
                    "public_key": public_key,
                    "remote_node_id": remote["node_id"],
                    "timestamp": time.time(),
                    "nonce": secrets.token_hex(32),
                })
                await _write_frame(stream, acknowledgement)
                return
            if request.get("type") == "federation.transition.gossip":
                if ("federation.transition.gossip" not in negotiated
                        or "federation.transition.gossip" not in local_capabilities
                        or transition_ledger is None):
                    await _write_frame(stream, {"type": "error", "code": "P2P_TRANSITION_GOSSIP_UNAVAILABLE"})
                    return
                gossip = _verify_transition_gossip_document(request, remote)
                applied = transition_ledger.apply(gossip["certificate"])
                node_id, public_key = _node_identity(key)
                acknowledgement = _sign_document(key, {
                    "type": "federation.transition.ack",
                    "sequence": applied["sequence"],
                    "digest": applied["digest"],
                    "node_id": node_id,
                    "public_key": public_key,
                    "remote_node_id": remote["node_id"],
                    "timestamp": time.time(),
                    "nonce": secrets.token_hex(32),
                })
                await _write_frame(stream, acknowledgement)
                return
            if request.get("type") == "release.status":
                request_id = request.get("request_id")
                if not isinstance(request_id, str) or not re.fullmatch(r"[0-9a-f]{32}", request_id):
                    await _write_frame(stream, {"type": "error", "code": "PEER_RELEASE_STATUS_REQUEST_ID_INVALID"})
                    return
                if ("release.receipt.read" not in negotiated
                        or "release.receipt.read" not in local_capabilities
                        or install_grant_store is None or install_state_dir is None):
                    await _write_frame(stream, {"type": "error", "code": "PEER_RELEASE_STATUS_UNAVAILABLE"})
                    return
                install_grant_store.verify_for_remote(
                    request.get("grant"), remote,
                    required_capability="release.receipt.read",
                )
                status_path = Path(install_state_dir) / "federation" / "node-process.json"
                if status_path.is_symlink() or not status_path.is_file():
                    await _write_frame(stream, {"type": "error", "code": "PEER_PROCESS_STATUS_MISSING"})
                    return
                process_status = json.loads(status_path.read_text(encoding="utf-8"))
                report_path = Path(install_state_dir) / "federation" / "libp2p" / "federation-report.json"
                if report_path.is_symlink() or not report_path.is_file():
                    await _write_frame(stream, {"type": "error", "code": "PEER_FEDERATION_REPORT_MISSING"})
                    return
                report = json.loads(report_path.read_text(encoding="utf-8"))
                report_mtime = report_path.stat().st_mtime
                report_interval = max(60, min(int(os.environ.get("IAO_LIBP2P_INTERVAL_SECONDS", "300")), 3600))
                if (report.get("schema") != "IAOGPT_LIBP2P_FEDERATION_V1"
                        or report.get("peer_id") != _peer_text(host.get_id())
                        or time.time() - report_mtime > report_interval * 2 + 60):
                    await _write_frame(stream, {"type": "error", "code": "PEER_FEDERATION_REPORT_STALE_OR_MISMATCHED"})
                    return
                node_id, public_key = _node_identity(key)
                if (process_status.get("node_id") != node_id
                        or process_status.get("public_key") != public_key
                        or process_status.get("schema") != "IAOGPT_NODE_PROCESS_SUPERVISOR_V1"
                        or process_status.get("status") not in {"RUNNING", "RUNNING_BASELINE"}
                        or not isinstance(process_status.get("updated_at"), (int, float))
                        or abs(time.time() - float(process_status["updated_at"])) > 60):
                    await _write_frame(stream, {"type": "error", "code": "PEER_PROCESS_STATUS_IDENTITY_OR_FRESHNESS_INVALID"})
                    return
                acknowledgement = _sign_document(key, {
                    "type": "release.status.receipt",
                    "request_id": request_id,
                    "node_id": node_id,
                    "public_key": public_key,
                    "remote_node_id": remote["node_id"],
                    "timestamp": time.time(),
                    "nonce": secrets.token_hex(32),
                    "process_status": process_status,
                    "federation_report_mtime": report_mtime,
                })
                await _write_frame(stream, acknowledgement)
                return
            if request.get("type") == "release.install":
                request_id = request.get("request_id")
                if not isinstance(request_id, str) or not re.fullmatch(r"[0-9a-f]{32}", request_id):
                    await _write_frame(stream, {"type": "error", "code": "PEER_RELEASE_INSTALL_REQUEST_ID_INVALID"})
                    return
                if ("release.install" not in negotiated
                        or "release.install" not in local_capabilities
                        or install_grant_store is None or install_state_dir is None):
                    await _write_frame(stream, {"type": "error", "code": "PEER_RELEASE_INSTALL_UNAVAILABLE"})
                    return
                from omega.peer_release_deployment import receive_release_bundle
                result = receive_release_bundle(
                    install_state_dir, remote, request.get("bundle"), install_grant_store,
                )
                node_id, public_key = _node_identity(key)
                acknowledgement = _sign_document(key, {
                    "type": "release.install.receipt",
                    "request_id": request_id,
                    "status": result["status"],
                    "manifest_digest": result["manifest_digest"],
                    "node_id": node_id,
                    "public_key": public_key,
                    "remote_node_id": remote["node_id"],
                    "timestamp": time.time(),
                    "nonce": secrets.token_hex(32),
                    "activation": result["activation"],
                })
                await _write_frame(stream, acknowledgement)
                return
            if request.get("type") == "promotion.attestation.publish":
                if (PROMOTION_CAPABILITY not in negotiated
                        or PROMOTION_CAPABILITY not in local_capabilities
                        or promotion_inbox is None):
                    await _write_frame(stream, {"type": "error", "code": "PROMOTION_ATTESTATION_UNAVAILABLE"})
                    return
                body = _validate_promotion_attestation(request.get("attestation"), remote)
                inbox = Path(promotion_inbox)
                inbox.mkdir(parents=True, exist_ok=True, mode=0o700)
                if inbox.is_symlink() or sum(1 for _ in inbox.glob("*.json")) >= 4096:
                    await _write_frame(stream, {"type": "error", "code": "PROMOTION_INBOX_CAPACITY"})
                    return
                destination = inbox / (body["manifest_digest"] + "-" + body["node_id"] + ".json")
                document = request["attestation"]
                encoded = json.dumps(document, sort_keys=True, separators=(",", ":"))
                if len(encoded.encode("utf-8")) > 96_000:
                    await _write_frame(stream, {"type": "error", "code": "PROMOTION_ATTESTATION_TOO_LARGE"})
                    return
                if destination.exists():
                    if destination.read_text(encoding="utf-8") != encoded:
                        await _write_frame(stream, {"type": "error", "code": "PROMOTION_ATTESTATION_CONFLICT"})
                        return
                else:
                    temporary = inbox / (destination.name + ".tmp")
                    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    if hasattr(os, "O_NOFOLLOW"):
                        flags |= os.O_NOFOLLOW
                    fd = os.open(temporary, flags, 0o600)
                    with os.fdopen(fd, "w", encoding="utf-8") as handle:
                        handle.write(encoded)
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.replace(temporary, destination)
                await _write_frame(stream, {
                    "type": "promotion.attestation.received",
                    "manifest_digest": body["manifest_digest"],
                    "node_id": body["node_id"],
                    "status": "STORED",
                })
                return
            if request.get("type") in {"edge.shard.store", "edge.shard.fetch"}:
                operation = request.get("type")
                required_capability = "edge.shard.store" if operation.endswith("store") else "edge.shard.fetch"
                if (required_capability not in negotiated
                        or required_capability not in local_capabilities
                        or replication_registry is None):
                    await _write_frame(stream, {"type": "error", "code": "EDGE_REPLICATION_UNAVAILABLE"})
                    return
                if sovereign_ledger is None:
                    await _write_frame(stream, {"type": "error", "code": "SOVEREIGN_SHARD_LEDGER_REQUIRED"})
                    return
                sovereign_ledger.require_admitted(
                    remote_transport_id, required_capability,
                    expected_public_key=remote["public_key"],
                )
                if operation == "edge.shard.store":
                    manifest = request.get("manifest")
                    index = request.get("shard_index")
                    encoded = request.get("ciphertext")
                    if not isinstance(encoded, str):
                        raise ValueError("EDGE_SHARD_CIPHERTEXT_INVALID")
                    ciphertext = base64.b64decode(encoded, validate=True)
                    from omega.edge_replication import create_replica_receipt
                    # The libp2p transport key and the federation signing key are
                    # intentionally independent. Bind both identities into the
                    # signed receipt instead of requiring them to be the same key.
                    local_peer_id = _peer_text(host.get_id())
                    # The admitted sender is authorized to request storage;
                    # the encrypted manifest's own Ed25519 signature independently
                    # authenticates its author. These identities may differ (for
                    # example, a peer can replicate data authored by another node).
                    # The sender still must hold the bilateral edge.shard.store lease.
                    manifest_signer = manifest.get("signing_public_key")
                    if not isinstance(manifest_signer, str):
                        raise ValueError("EDGE_MANIFEST_SIGNER_MISSING")
                    try:
                        expected_manifest_signer = bytes.fromhex(manifest_signer)
                    except ValueError as exc:
                        raise ValueError("EDGE_MANIFEST_SIGNER_INVALID") from exc
                    stored = replication_registry.store_local_replica(
                        manifest, index, ciphertext, local_peer_id=local_peer_id,
                        expected_signer=expected_manifest_signer,
                    )
                    receipt = create_replica_receipt(
                        key, manifest_id=stored["manifest_id"],
                        shard_index=stored["shard_index"],
                        shard_sha256=stored["shard_sha256"],
                        peer_id=stored["peer_id"],
                    )
                    await _write_frame(stream, {
                        "type": "edge.shard.receipt", "status": "AVAILABLE",
                        "receipt": receipt,
                    })
                    return
                manifest_id = request.get("manifest_id")
                index = request.get("shard_index")
                ciphertext = replication_registry.fetch_local(manifest_id, index)
                await _write_frame(stream, {
                    "type": "edge.shard.data", "manifest_id": manifest_id,
                    "shard_index": index,
                    "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
                })
                return
            if request.get("type") == "edge.resource.revoke":
                if ("edge.resource.revoke" not in negotiated
                        or "edge.resource.revoke" not in local_capabilities
                        or admission_registry is None):
                    await _write_frame(stream, {"type": "error", "code": "EDGE_REVOCATION_UNAVAILABLE"})
                    return
                revocation = request.get("revocation")
                verified = verify_edge_revocation(
                    revocation, expected_public_key=remote["public_key"],
                )
                admission_registry.revoke(verified["node_id"])
                receipt = _create_revocation_receipt(
                    key, subject_node_id=verified["node_id"],
                    request_id=verified["request_id"],
                )
                await _write_frame(stream, {
                    "type": "edge.resource.revoked",
                    "receipt": receipt,
                })
                return
            if request.get("type") == "edge.resource.offer":
                if ("edge.resource.offer" not in negotiated
                        or "edge.resource.offer" not in local_capabilities
                        or admission_registry is None):
                    await _write_frame(stream, {"type": "error", "code": "EDGE_ADMISSION_UNAVAILABLE"})
                    return
                offer = request.get("offer")
                if not isinstance(offer, dict) or offer.get("public_key") != remote["public_key"]:
                    await _write_frame(stream, {"type": "error", "code": "EDGE_OFFER_IDENTITY_MISMATCH"})
                    return
                admitted = admission_registry.admit(offer)
                await _write_frame(stream, {
                    "type": "edge.resource.admitted",
                    "node_id": admitted["node_id"],
                    "status": admitted["status"],
                    "lease_expires_at": admitted["lease_expires_at"],
                })
                return
            if request.get("type") != "reasoning.request":
                await _write_frame(stream, {"type": "error", "code": "UNSUPPORTED_MESSAGE"})
                return
            capability = request.get("capability")
            prompt = request.get("prompt")
            if (not isinstance(capability, str)
                    or capability not in REASONING_CAPABILITIES
                    or capability not in negotiated
                    or capability not in local_capabilities
                    or reasoning_handler is None
                    or not isinstance(prompt, str) or not 1 <= len(prompt) <= 16000):
                await _write_frame(stream, {"type": "error", "code": "CAPABILITY_NOT_AVAILABLE"})
                return
            result = reasoning_handler({
                "prompt": prompt,
                "model": str(request.get("model", ""))[:120],
                "request_id": str(request.get("request_id", ""))[:80],
                "remote_node_id": remote["node_id"],
                "capability": capability,
            })
            if inspect.isawaitable(result):
                with trio.fail_after(65):
                    result = await result
            if not isinstance(result, dict):
                raise ValueError("P2P_REASONING_HANDLER_INVALID_RESULT")
            safe_result = {
                "type": "reasoning.response",
                "request_id": str(request.get("request_id", ""))[:80],
                "node_id": _node_identity(key)[0],
                "result": str(result.get("content", ""))[:24000],
                "model": str(result.get("model", ""))[:120],
                "usage": result.get("usage") if isinstance(result.get("usage"), dict) else {},
            }
            await _write_frame(stream, safe_result)
        except Exception as exc:
            # Surface stable protocol error codes for diagnosis without exposing
            # exception text, filesystem paths, or implementation details.
            code = str(exc) if isinstance(exc, ValueError) and re.fullmatch(r"[A-Z0-9_]{1,96}", str(exc)) else "PEER_PROTOCOL_REJECTED"
            try:
                await _write_frame(stream, {"type": "error", "code": code})
            except Exception:
                pass
        finally:
            try:
                await stream.close()
            except Exception:
                pass

    return handle


async def request_reasoning(host: Any, peer_id: Any, key: Ed25519PrivateKey,
                            capabilities: list[str], *, prompt: str, consent: bool = False,
                            model: str = "", capability: str = "llm.reasoning") -> dict[str, Any]:
    """Request one bounded reasoning operation from a mutually verified peer."""
    if not isinstance(prompt, str) or not 1 <= len(prompt) <= 16000:
        raise ValueError("P2P_REASONING_PROMPT_INVALID")
    if capability not in REASONING_CAPABILITIES:
        raise ValueError("P2P_REASONING_CAPABILITY_INVALID")
    stream, attestation = await open_verified_stream(
        host, peer_id, key, capabilities, consent=consent,
    )
    try:
        if capability not in attestation["negotiated_capabilities"]:
            raise ValueError("P2P_REASONING_CAPABILITY_NOT_NEGOTIATED")
        request_id = secrets.token_hex(16)
        await _write_frame(stream, {
            "type": "reasoning.request",
            "request_id": request_id,
            "capability": capability,
            "model": str(model)[:120],
            "prompt": prompt,
        })
        response = await _read_frame(stream)
        if response.get("type") != "reasoning.response":
            raise ValueError(str(response.get("code", "P2P_REASONING_FAILED")))
        if response.get("request_id") != request_id:
            raise ValueError("P2P_REASONING_REQUEST_ID_MISMATCH")
        return {"attestation": attestation, "response": response}
    finally:
        try:
            await stream.close()
        except Exception:
            pass


def register_protocol(host: Any, key: Ed25519PrivateKey,
                      capabilities: list[str], *, consent: bool = False,
                      reasoning_handler: ReasoningHandler | None = None,
                      admission_registry: Any | None = None,
                      replication_registry: Any | None = None,
                      promotion_inbox: str | Path | None = None,
                      install_grant_store: Any | None = None,
                      install_state_dir: str | Path | None = None,
                      transition_ledger: Any | None = None,
                      evidence_inbox: Any | None = None,
                      sovereign_ledger: Any | None = None) -> None:
    """Register /iao/federation/1.0.0 on a running libp2p host."""
    host.set_stream_handler(
        PROTOCOL_ID,
        make_stream_handler(
            host, key, capabilities, consent=consent,
            reasoning_handler=reasoning_handler,
            admission_registry=admission_registry,
            replication_registry=replication_registry,
            promotion_inbox=promotion_inbox,
            install_grant_store=install_grant_store,
            install_state_dir=install_state_dir,
            transition_ledger=transition_ledger,
            evidence_inbox=evidence_inbox,
            sovereign_ledger=sovereign_ledger,
        ),
    )


async def publish_discovery_evidence(
    host: Any, peer_id: Any, key: Ed25519PrivateKey,
    capabilities: list[str], records: list[dict[str, Any]], *,
    consent: bool = False,
) -> dict[str, Any]:
    """Share bounded local DHT observations with an authenticated peer."""
    if not isinstance(records, list) or len(records) > MAX_DISCOVERY_EVIDENCE:
        raise ValueError("P2P_DISCOVERY_EVIDENCE_BATCH_INVALID")
    stream, remote = await open_verified_stream(host, peer_id, key, capabilities, consent=consent)
    try:
        if DISCOVERY_EVIDENCE_CAPABILITY not in remote["negotiated_capabilities"]:
            raise ValueError("P2P_DISCOVERY_EVIDENCE_CAPABILITY_NOT_NEGOTIATED")
        node_id, public_key = _node_identity(key)
        clean = []
        for record in records:
            if not isinstance(record, dict):
                continue
            peer_text, addresses = record.get("peer_id"), record.get("multiaddrs")
            if not isinstance(peer_text, str) or not isinstance(addresses, list):
                continue
            valid = [addr for addr in addresses if is_public_dialable_multiaddr(addr, expected_peer_id=peer_text)]
            if valid:
                clean.append({"peer_id": peer_text, "multiaddrs": valid[:16]})
        clean = clean[:MAX_DISCOVERY_EVIDENCE]
        body = {
            "type": "federation.discovery.evidence",
            "sender_node_id": node_id, "sender_public_key": public_key,
            "issued_at": time.time(), "nonce": secrets.token_hex(32),
            "records": clean,
        }
        document = dict(body, signature=key.sign(DISCOVERY_EVIDENCE_DOMAIN + _canonical(body)).hex())
        await _write_frame(stream, document)
        response = await _read_frame(stream)
        if response.get("type") != "federation.discovery.evidence.ack":
            raise ValueError(str(response.get("code", "P2P_DISCOVERY_EVIDENCE_REJECTED")))
        ack = {k: v for k, v in response.items() if k != "signature"}
        if (ack.get("node_id") != remote["node_id"]
                or ack.get("public_key") != remote["public_key"]
                or ack.get("remote_node_id") != node_id
                or ack.get("accepted") != len(clean)
                or not isinstance(ack.get("timestamp"), (int, float))
                or abs(time.time() - float(ack["timestamp"])) > MAX_CLOCK_SKEW
                or not isinstance(ack.get("nonce"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", ack["nonce"])
                or not isinstance(response.get("signature"), str)):
            raise ValueError("P2P_DISCOVERY_EVIDENCE_ACK_INVALID")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(remote["public_key"])).verify(
            bytes.fromhex(response["signature"]), DOMAIN + _canonical(ack),
        )
        return {"remote": remote, "accepted": ack["accepted"]}
    finally:
        try:
            await stream.close()
        except Exception:
            pass

async def publish_federation_transition(
    host: Any, peer_id: Any, key: Ed25519PrivateKey,
    capabilities: list[str], certificate: dict[str, Any], *,
    consent: bool = False,
) -> dict[str, Any]:
    """Gossip a BFT-certified transition over a mutually authenticated libp2p stream."""
    if not isinstance(certificate, dict):
        raise ValueError("P2P_TRANSITION_CERTIFICATE_REQUIRED")
    stream, remote = await open_verified_stream(
        host, peer_id, key, capabilities, consent=consent,
    )
    try:
        capability = "federation.transition.gossip"
        if capability not in remote["negotiated_capabilities"]:
            raise ValueError("P2P_TRANSITION_GOSSIP_NOT_NEGOTIATED")
        node_id, public_key = _node_identity(key)
        body = {
            "type": "federation.transition.gossip",
            "sender_node_id": node_id,
            "sender_public_key": public_key,
            "issued_at": time.time(),
            "nonce": secrets.token_hex(32),
            "certificate": certificate,
        }
        document = dict(body, signature=key.sign(DOMAIN + _canonical(body)).hex())
        await _write_frame(stream, document)
        response = await _read_frame(stream)
        if response.get("type") != "federation.transition.ack":
            raise ValueError(str(response.get("code", "P2P_TRANSITION_GOSSIP_REJECTED")))
        ack = {k: v for k, v in response.items() if k != "signature"}
        if (ack.get("node_id") != remote["node_id"]
                or ack.get("public_key") != remote["public_key"]
                or ack.get("remote_node_id") != node_id
                or not isinstance(ack.get("sequence"), int)
                or not isinstance(ack.get("digest"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", ack["digest"])
                or not isinstance(ack.get("timestamp"), (int, float))
                or abs(time.time() - float(ack["timestamp"])) > MAX_CLOCK_SKEW
                or not isinstance(ack.get("nonce"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", ack["nonce"])
                or not isinstance(response.get("signature"), str)):
            raise ValueError("P2P_TRANSITION_ACK_BINDING_INVALID")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(remote["public_key"])).verify(
            bytes.fromhex(response["signature"]), DOMAIN + _canonical(ack),
        )
        return {"remote": remote, "acknowledgement": ack}
    finally:
        try:
            await stream.close()
        except Exception:
            pass


async def submit_resource_offer(
    host: Any,
    peer_id: Any,
    key: Ed25519PrivateKey,
    capabilities: list[str],
    offer: dict[str, Any],
    *,
    consent: bool = False,
) -> dict[str, Any]:
    """Submit a signed, locally consented edge offer to a verified libp2p peer."""
    if not isinstance(offer, dict) or offer.get("consent") is not True:
        raise ValueError("P2P_EDGE_OFFER_CONSENT_REQUIRED")
    stream, attestation = await open_verified_stream(
        host, peer_id, key, capabilities, consent=consent,
    )
    try:
        if ("edge.resource.offer" not in attestation["negotiated_capabilities"]
                or offer.get("public_key") != _node_identity(key)[1]):
            raise ValueError("P2P_EDGE_OFFER_CAPABILITY_OR_IDENTITY_MISMATCH")
        request_id = secrets.token_hex(16)
        await _write_frame(stream, {
            "type": "edge.resource.offer", "request_id": request_id, "offer": offer,
        })
        response = await _read_frame(stream)
        if response.get("type") != "edge.resource.admitted":
            raise ValueError(str(response.get("code", "P2P_EDGE_ADMISSION_FAILED")))
        return {"attestation": attestation, "admission": response}
    finally:
        try:
            await stream.close()
        except Exception:
            pass


async def submit_edge_revocation(
    host: Any, peer_id: Any, key: Ed25519PrivateKey,
    capabilities: list[str], *, consent: bool = False,
) -> dict[str, Any]:
    """Send an owner-signed revocation and require a peer-signed acknowledgement."""
    stream, attestation = await open_verified_stream(
        host, peer_id, key, capabilities, consent=consent,
    )
    try:
        if "edge.resource.revoke" not in attestation["negotiated_capabilities"]:
            raise ValueError("P2P_EDGE_REVOCATION_NOT_NEGOTIATED")
        revocation = create_edge_revocation(key)
        await _write_frame(stream, {
            "type": "edge.resource.revoke", "revocation": revocation,
        })
        response = await _read_frame(stream)
        if response.get("type") != "edge.resource.revoked":
            raise ValueError(str(response.get("code", "P2P_EDGE_REVOCATION_FAILED")))
        verified = verify_edge_revocation_receipt(
            response.get("receipt"),
            expected_issuer_node_id=attestation["node_id"],
            expected_subject_node_id=revocation["node_id"],
            expected_request_id=revocation["request_id"],
        )
        return {"attestation": attestation, "revocation": verified}
    finally:
        try:
            await stream.close()
        except Exception:
            pass


def require_active_storage_peer(attestation: dict[str, Any], admission_registry: Any) -> dict[str, Any]:
    """Fail closed unless this exact authenticated peer has an active storage lease."""
    if admission_registry is None:
        raise ValueError("P2P_EDGE_PEER_ADMISSION_REQUIRED")
    try:
        public = bytes.fromhex(attestation["public_key"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("P2P_EDGE_PEER_IDENTITY_INVALID") from exc
    if len(public) != 32:
        raise ValueError("P2P_EDGE_PEER_IDENTITY_INVALID")
    node_id = hashlib.sha256(public).hexdigest()
    admission = admission_registry.get(node_id)
    if (not isinstance(admission, dict)
            or admission.get("node_id") != node_id
            or admission.get("status") != "ACTIVE_LIMITED"
            or admission.get("role") != "storage"
            or admission.get("granted_resources", {}).get("storage_bytes", 0) <= 0):
        raise ValueError("P2P_EDGE_PEER_NOT_AUTHORIZED_FOR_STORAGE")
    return admission


async def store_shard_on_peer(
    host: Any, peer_id: Any, key: Ed25519PrivateKey,
    capabilities: list[str], manifest: dict[str, Any],
    shard_index: int, ciphertext: bytes, *, consent: bool = False,
    admission_registry: Any | None = None,
    sovereign_ledger: Any | None = None,
) -> dict[str, Any]:
    """Send ciphertext only to a peer with active resource and bilateral ledger leases."""
    if sovereign_ledger is None:
        raise ValueError("SOVEREIGN_SHARD_LEDGER_REQUIRED")
    sovereign_ledger.require_admitted(_peer_text(peer_id), "edge.shard.store")
    if not isinstance(ciphertext, bytes) or len(ciphertext) > MAX_FRAME:
        raise ValueError("P2P_EDGE_SHARD_SIZE_INVALID")
    stream, attestation = await open_verified_stream(
        host, peer_id, key, capabilities, consent=consent,
    )
    try:
        sovereign_ledger.require_admitted(
            _peer_text(peer_id), "edge.shard.store",
            expected_public_key=attestation["public_key"],
        )
        if "edge.shard.store" not in attestation["negotiated_capabilities"]:
            raise ValueError("P2P_EDGE_SHARD_STORE_NOT_NEGOTIATED")
        admission = require_active_storage_peer(attestation, admission_registry)
        if len(ciphertext) > admission["granted_resources"]["storage_bytes"]:
            raise ValueError("P2P_EDGE_PEER_STORAGE_OFFER_TOO_SMALL")
        await _write_frame(stream, {
            "type": "edge.shard.store", "manifest": manifest,
            "shard_index": shard_index,
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        })
        response = await _read_frame(stream)
        if response.get("type") != "edge.shard.receipt" or response.get("status") != "AVAILABLE":
            raise ValueError(str(response.get("code", "P2P_EDGE_SHARD_STORE_FAILED")))
        return {"attestation": attestation, "receipt": response["receipt"]}
    finally:
        try:
            await stream.close()
        except Exception:
            pass


async def fetch_shard_from_peer(
    host: Any, peer_id: Any, key: Ed25519PrivateKey,
    capabilities: list[str], manifest_id: str, shard_index: int, *,
    consent: bool = False,
    sovereign_ledger: Any | None = None,
) -> dict[str, Any]:
    """Fetch ciphertext only from a peer with a live bilateral fetch capability."""
    if sovereign_ledger is None:
        raise ValueError("SOVEREIGN_SHARD_LEDGER_REQUIRED")
    sovereign_ledger.require_admitted(_peer_text(peer_id), "edge.shard.fetch")
    stream, attestation = await open_verified_stream(
        host, peer_id, key, capabilities, consent=consent,
    )
    try:
        sovereign_ledger.require_admitted(
            _peer_text(peer_id), "edge.shard.fetch",
            expected_public_key=attestation["public_key"],
        )
        if "edge.shard.fetch" not in attestation["negotiated_capabilities"]:
            raise ValueError("P2P_EDGE_SHARD_FETCH_NOT_NEGOTIATED")
        await _write_frame(stream, {
            "type": "edge.shard.fetch", "manifest_id": manifest_id,
            "shard_index": shard_index,
        })
        response = await _read_frame(stream)
        if response.get("type") != "edge.shard.data":
            raise ValueError(str(response.get("code", "P2P_EDGE_SHARD_FETCH_FAILED")))
        ciphertext = base64.b64decode(response["ciphertext"], validate=True)
        return {"attestation": attestation, "ciphertext": ciphertext}
    finally:
        try:
            await stream.close()
        except Exception:
            pass


async def publish_promotion_attestation(
    host: Any,
    peer_id: Any,
    key: Ed25519PrivateKey,
    capabilities: list[str],
    attestation: dict[str, Any],
    *,
    consent: bool = False,
) -> dict[str, Any]:
    """Gossip a peer-signed release qualification over authenticated libp2p."""
    stream, remote = await open_verified_stream(
        host, peer_id, key, capabilities, consent=consent,
    )
    try:
        if PROMOTION_CAPABILITY not in remote["negotiated_capabilities"]:
            raise ValueError("P2P_PROMOTION_CAPABILITY_NOT_NEGOTIATED")
        local_id, local_public = _node_identity(key)
        if attestation.get("node_id") != local_id or attestation.get("public_key") != local_public:
            raise ValueError("P2P_PROMOTION_ATTESTATION_NOT_LOCAL_IDENTITY")
        _validate_promotion_attestation(
            attestation,
            {"node_id": local_id, "public_key": local_public},
        )
        await _write_frame(stream, {
            "type": "promotion.attestation.publish",
            "attestation": attestation,
        })
        response = await _read_frame(stream)
        if (response.get("type") != "promotion.attestation.received"
                or response.get("status") != "STORED"
                or response.get("node_id") != local_id):
            raise ValueError(str(response.get("code", "P2P_PROMOTION_ATTESTATION_REJECTED")))
        return {"remote": remote, "receipt": response}
    finally:
        try:
            await stream.close()
        except Exception:
            pass



async def publish_release_bundle(
    host: Any,
    peer_id: Any,
    key: Ed25519PrivateKey,
    capabilities: list[str],
    release_path: str | Path,
    grant: dict[str, Any],
    *,
    consent: bool = False,
) -> dict[str, Any]:
    """Send a signed release only when the receiving peer issued a matching grant."""
    if not isinstance(grant, dict):
        raise ValueError("P2P_RELEASE_INSTALL_GRANT_REQUIRED")
    from omega.peer_install_authorization import node_id, verify_install_grant
    from omega.peer_release_deployment import build_release_bundle
    stream, attestation = await open_verified_stream(
        host, peer_id, key, capabilities, consent=consent,
    )
    try:
        local_public = key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw,
        )
        if (node_id(local_public) != grant.get("grantee_node_id")
                or grant.get("issuer_node_id") != attestation["node_id"]
                or "release.install" not in attestation["negotiated_capabilities"]):
            raise ValueError("P2P_RELEASE_INSTALL_GRANT_PEER_OR_CAPABILITY_MISMATCH")
        grant_issuer = bytes.fromhex(attestation["public_key"])
        authorization = verify_install_grant(
            grant, trusted_issuer_public_key=grant_issuer,
            expected_grantee_public_key=local_public,
            required_capability="release.install",
        )
        for capability in ("release.activate", "release.restart"):
            verify_install_grant(
                grant, trusted_issuer_public_key=grant_issuer,
                expected_grantee_public_key=local_public,
                required_capability=capability,
            )
        bundle = build_release_bundle(release_path, grant)
        if len(_canonical(bundle)) > authorization["max_artifact_bytes"]:
            raise ValueError("P2P_RELEASE_BUNDLE_EXCEEDS_GRANTED_SIZE")
        request_id = secrets.token_hex(16)
        await _write_frame(stream, {"type": "release.install", "request_id": request_id, "bundle": bundle})
        response = await _read_frame(stream)
        if response.get("type") != "release.install.receipt":
            raise ValueError(str(response.get("code", "P2P_RELEASE_INSTALL_REJECTED")))
        body = {k: v for k, v in response.items() if k != "signature"}
        public_raw = bytes.fromhex(attestation["public_key"])
        if (body.get("request_id") != request_id
                or not isinstance(body.get("timestamp"), (int, float))
                or abs(time.time() - float(body["timestamp"])) > 60
                or not isinstance(body.get("nonce"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", body["nonce"])
                or body.get("node_id") != attestation["node_id"]
                or body.get("public_key") != attestation["public_key"]
                or body.get("remote_node_id") != node_id(local_public)
                or body.get("manifest_digest") != Path(release_path).name
                or not isinstance(response.get("signature"), str)):
            raise ValueError("P2P_RELEASE_INSTALL_RECEIPT_BINDING_INVALID")
        Ed25519PublicKey.from_public_bytes(public_raw).verify(
            bytes.fromhex(response["signature"]), DOMAIN + _canonical(body),
        )
        return {"attestation": attestation, "receipt": body, "signed_receipt": response}
    finally:
        try:
            await stream.close()
        except Exception:
            pass



async def request_release_status(
    host: Any,
    peer_id: Any,
    key: Ed25519PrivateKey,
    capabilities: list[str],
    grant: dict[str, Any],
    *,
    consent: bool = False,
) -> dict[str, Any]:
    """Fetch and verify the remote node's signed supervisor/restart status."""
    from omega.peer_install_authorization import node_id, verify_install_grant
    stream, attestation = await open_verified_stream(
        host, peer_id, key, capabilities, consent=consent,
    )
    try:
        local_public = key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw,
        )
        if (node_id(local_public) != grant.get("grantee_node_id")
                or grant.get("issuer_node_id") != attestation["node_id"]
                or "release.receipt.read" not in attestation["negotiated_capabilities"]):
            raise ValueError("P2P_RELEASE_STATUS_GRANT_OR_CAPABILITY_MISMATCH")
        verify_install_grant(
            grant, trusted_issuer_public_key=bytes.fromhex(attestation["public_key"]),
            expected_grantee_public_key=local_public,
            required_capability="release.receipt.read",
        )
        request_id = secrets.token_hex(16)
        await _write_frame(stream, {"type": "release.status", "request_id": request_id, "grant": grant})
        response = await _read_frame(stream)
        if response.get("type") != "release.status.receipt":
            raise ValueError(str(response.get("code", "P2P_RELEASE_STATUS_FAILED")))
        body = {k: v for k, v in response.items() if k != "signature"}
        remote_public = bytes.fromhex(attestation["public_key"])
        if (body.get("request_id") != request_id
                or not isinstance(body.get("timestamp"), (int, float))
                or abs(time.time() - float(body["timestamp"])) > 60
                or not isinstance(body.get("nonce"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", body["nonce"])
                or body.get("node_id") != attestation["node_id"]
                or body.get("public_key") != attestation["public_key"]
                or body.get("remote_node_id") != node_id(local_public)
                or not isinstance(body.get("federation_report_mtime"), (int, float))
                or time.time() - float(body["federation_report_mtime"]) > 7260
                or not isinstance(response.get("signature"), str)):
            raise ValueError("P2P_RELEASE_STATUS_RECEIPT_BINDING_INVALID")
        Ed25519PublicKey.from_public_bytes(remote_public).verify(
            bytes.fromhex(response["signature"]), DOMAIN + _canonical(body),
        )
        process_status = body.get("process_status")
        if not isinstance(process_status, dict):
            raise ValueError("P2P_REMOTE_PROCESS_STATUS_INVALID")
        status_body = {k: v for k, v in process_status.items() if k != "signature"}
        status_signature = process_status.get("signature")
        if (status_body.get("node_id") != attestation["node_id"]
                or status_body.get("public_key") != attestation["public_key"]
                or status_body.get("schema") != "IAOGPT_NODE_PROCESS_SUPERVISOR_V1"
                or status_body.get("status") not in {"RUNNING", "RUNNING_BASELINE"}
                or not isinstance(status_body.get("updated_at"), (int, float))
                or abs(time.time() - float(status_body["updated_at"])) > 60
                or not isinstance(status_signature, str)):
            raise ValueError("P2P_REMOTE_PROCESS_STATUS_BINDING_OR_FRESHNESS_INVALID")
        Ed25519PublicKey.from_public_bytes(remote_public).verify(
            bytes.fromhex(status_signature),
            b"IAOGPT_NODE_PROCESS_STATUS_V1\x00" + _canonical(status_body),
        )
        return {"attestation": attestation, "status": status_body, "signed_status": process_status}
    finally:
        try:
            await stream.close()
        except Exception:
            pass
