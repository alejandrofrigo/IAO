"""Provider-independent protocol negotiation and canonical message language.

The interoperability core defines signed, versioned envelopes and an explicit
adapter registry. It does not claim to speak a remote platform unless a
compatible adapter is installed and that remote endpoint accepts the session.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

INTEROP_PROTOCOL_ID = "/iaogpt/interop/1.0.0"
INTEROP_SCHEMA = "IAOGPT_INTEROPERABLE_ENVELOPE_V1"
MAX_ENVELOPE_BYTES = 1_048_576
MAX_CAPABILITIES = 256
MAX_CAPABILITY_LENGTH = 128
SIGNING_DOMAIN = b"IAOGPT_INTEROPERABLE_ENVELOPE_V1\x00"


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


@dataclass(frozen=True)
class FormatAdapter:
    media_type: str
    encode: Callable[[Any], bytes]
    decode: Callable[[bytes], Any]


def _json_encode(value: Any) -> bytes:
    return canonical_json(value)


def _json_decode(value: bytes) -> Any:
    return json.loads(value.decode("utf-8"))


def _text_encode(value: Any) -> bytes:
    if not isinstance(value, str):
        raise TypeError("INTEROP_TEXT_VALUE_REQUIRED")
    return value.encode("utf-8")


def _text_decode(value: bytes) -> str:
    return value.decode("utf-8", errors="strict")


def _binary_encode(value: Any) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError("INTEROP_BINARY_VALUE_REQUIRED")
    return bytes(value)


def _binary_decode(value: bytes) -> bytes:
    return value


class InteroperabilityRegistry:
    """Explicit local adapters; registration never grants network authority."""

    def __init__(self) -> None:
        self._formats: dict[str, FormatAdapter] = {}
        self._protocols: set[str] = set()
        self._transports: set[str] = set()

    def register_format(self, adapter: FormatAdapter) -> None:
        media_type = adapter.media_type.strip().lower()
        if not media_type or "/" not in media_type or len(media_type) > 128:
            raise ValueError("INTEROP_MEDIA_TYPE_INVALID")
        self._formats[media_type] = FormatAdapter(
            media_type, adapter.encode, adapter.decode
        )

    def register_protocol(self, protocol_id: str) -> None:
        self._register_identifier(protocol_id, self._protocols)

    def register_transport(self, transport_id: str) -> None:
        self._register_identifier(transport_id, self._transports)

    @staticmethod
    def _register_identifier(value: str, target: set[str]) -> None:
        if (not isinstance(value, str) or not value
                or len(value) > MAX_CAPABILITY_LENGTH
                or not value.isascii()
                or any(ord(ch) < 33 or ord(ch) > 126 for ch in value)):
            raise ValueError("INTEROP_IDENTIFIER_INVALID")
        target.add(value)

    @property
    def formats(self) -> tuple[str, ...]:
        return tuple(sorted(self._formats))

    @property
    def protocols(self) -> tuple[str, ...]:
        return tuple(sorted(self._protocols))

    @property
    def transports(self) -> tuple[str, ...]:
        return tuple(sorted(self._transports))

    def encode(self, media_type: str, value: Any) -> bytes:
        adapter = self._formats.get(media_type.lower())
        if adapter is None:
            raise ValueError("INTEROP_FORMAT_NOT_SUPPORTED")
        payload = adapter.encode(value)
        if not isinstance(payload, bytes) or len(payload) > MAX_ENVELOPE_BYTES:
            raise ValueError("INTEROP_PAYLOAD_SIZE_INVALID")
        return payload

    def decode(self, media_type: str, payload: bytes) -> Any:
        adapter = self._formats.get(media_type.lower())
        if adapter is None:
            raise ValueError("INTEROP_FORMAT_NOT_SUPPORTED")
        if not isinstance(payload, bytes) or len(payload) > MAX_ENVELOPE_BYTES:
            raise ValueError("INTEROP_PAYLOAD_SIZE_INVALID")
        return adapter.decode(payload)


def default_registry() -> InteroperabilityRegistry:
    registry = InteroperabilityRegistry()
    registry.register_format(FormatAdapter(
        "application/json", _json_encode, _json_decode
    ))
    registry.register_format(FormatAdapter(
        "text/plain; charset=utf-8", _text_encode, _text_decode
    ))
    registry.register_format(FormatAdapter(
        "application/octet-stream", _binary_encode, _binary_decode
    ))
    registry.register_protocol(INTEROP_PROTOCOL_ID)
    # This identifies the existing transport, not a claim of universal reach.
    registry.register_transport("libp2p")
    return registry


def build_capability_manifest(registry: InteroperabilityRegistry) -> dict[str, Any]:
    return {
        "schema": "IAOGPT_INTEROP_CAPABILITIES_V1",
        "interop_protocol": INTEROP_PROTOCOL_ID,
        "protocols": list(registry.protocols),
        "transports": list(registry.transports),
        "media_types": list(registry.formats),
        "adapter_model": "EXPLICIT_OPT_IN_EXTENSIBLE_REGISTRY",
        "central_coordinator_required": False,
    }


def negotiate_capabilities(local: dict[str, Any],
                           remote: dict[str, Any]) -> dict[str, list[str]]:
    """Return only the exact protocol, transport and format intersection."""
    if not isinstance(local, dict) or not isinstance(remote, dict):
        raise ValueError("INTEROP_MANIFEST_INVALID")
    result: dict[str, list[str]] = {}
    for field in ("protocols", "transports", "media_types"):
        left, right = local.get(field), remote.get(field)
        if (not isinstance(left, list) or not isinstance(right, list)
                or len(left) > MAX_CAPABILITIES or len(right) > MAX_CAPABILITIES
                or any(not isinstance(x, str) or len(x) > MAX_CAPABILITY_LENGTH
                       for x in left + right)):
            raise ValueError("INTEROP_CAPABILITY_LIST_INVALID")
        result[field] = sorted(set(left).intersection(right))
    return result


def create_signed_envelope(
    key: Ed25519PrivateKey, *, sender_peer_id: str, recipient_peer_id: str,
    capability: str, media_type: str, payload: bytes, sequence: int,
    nonce: str | None = None, created_at: int | None = None,
) -> dict[str, Any]:
    if not sender_peer_id or not recipient_peer_id or sender_peer_id == recipient_peer_id:
        raise ValueError("INTEROP_PEER_BINDING_INVALID")
    if not capability or len(capability) > MAX_CAPABILITY_LENGTH:
        raise ValueError("INTEROP_CAPABILITY_INVALID")
    if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 0:
        raise ValueError("INTEROP_SEQUENCE_INVALID")
    if not isinstance(payload, bytes) or len(payload) > MAX_ENVELOPE_BYTES:
        raise ValueError("INTEROP_PAYLOAD_SIZE_INVALID")
    body = {
        "schema": INTEROP_SCHEMA,
        "sender_peer_id": sender_peer_id,
        "recipient_peer_id": recipient_peer_id,
        "capability": capability,
        "media_type": media_type.lower(),
        "payload_b64": base64.b64encode(payload).decode("ascii"),
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "sequence": sequence,
        "nonce": nonce or secrets.token_hex(32),
        "created_at": int(time.time()) if created_at is None else created_at,
    }
    return {**body, "signature": key.sign(SIGNING_DOMAIN + canonical_json(body)).hex()}


def verify_signed_envelope(
    envelope: dict[str, Any], public_key: Ed25519PublicKey, *,
    expected_sender: str, expected_recipient: str, now: int | None = None,
    max_age_seconds: int = 300,
) -> dict[str, Any]:
    if not isinstance(envelope, dict) or envelope.get("schema") != INTEROP_SCHEMA:
        raise ValueError("INTEROP_ENVELOPE_SCHEMA_INVALID")
    body = {k: v for k, v in envelope.items() if k != "signature"}
    if (body.get("sender_peer_id") != expected_sender
            or body.get("recipient_peer_id") != expected_recipient):
        raise ValueError("INTEROP_PEER_BINDING_INVALID")
    timestamp = body.get("created_at")
    if not isinstance(timestamp, int) or isinstance(timestamp, bool):
        raise ValueError("INTEROP_TIMESTAMP_INVALID")
    current = int(time.time()) if now is None else now
    if abs(current - timestamp) > max_age_seconds:
        raise ValueError("INTEROP_ENVELOPE_EXPIRED")
    nonce = body.get("nonce")
    if not isinstance(nonce, str) or len(nonce) != 64:
        raise ValueError("INTEROP_NONCE_INVALID")
    try:
        payload = base64.b64decode(body["payload_b64"], validate=True)
        signature = bytes.fromhex(envelope["signature"])
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError("INTEROP_ENCODING_INVALID") from exc
    if len(payload) > MAX_ENVELOPE_BYTES:
        raise ValueError("INTEROP_PAYLOAD_SIZE_INVALID")
    if hashlib.sha256(payload).hexdigest() != body.get("payload_sha256"):
        raise ValueError("INTEROP_PAYLOAD_DIGEST_INVALID")
    try:
        public_key.verify(signature, SIGNING_DOMAIN + canonical_json(body))
    except Exception as exc:
        raise ValueError("INTEROP_SIGNATURE_INVALID") from exc
    return {**body, "payload": payload}


DEFAULT_REGISTRY = default_registry()


def _signed_manifest(key: Ed25519PrivateKey, *, sender_peer_id: str,
                     recipient_peer_id: str, manifest: dict[str, Any]) -> dict[str, Any]:
    body = {
        "type": "iaogpt.interop.manifest",
        "sender_peer_id": sender_peer_id,
        "recipient_peer_id": recipient_peer_id,
        "manifest": manifest,
        "nonce": secrets.token_hex(32),
        "created_at": int(time.time()),
    }
    return {**body, "signature": key.sign(
        b"IAOGPT_INTEROP_MANIFEST_V1\\x00" + canonical_json(body)
    ).hex()}


def _verify_signed_manifest(document: dict[str, Any], public_key_hex: str, *,
                            expected_sender: str, expected_recipient: str,
                            expected_manifest_schema: str = "IAOGPT_INTEROP_CAPABILITIES_V1") -> dict[str, Any]:
    if (not isinstance(document, dict)
            or document.get("type") != "iaogpt.interop.manifest"
            or document.get("sender_peer_id") != expected_sender
            or document.get("recipient_peer_id") != expected_recipient):
        raise ValueError("INTEROP_MANIFEST_PEER_BINDING_INVALID")
    nonce = document.get("nonce")
    timestamp = document.get("created_at")
    if not isinstance(nonce, str) or len(nonce) != 64:
        raise ValueError("INTEROP_MANIFEST_NONCE_INVALID")
    if not isinstance(timestamp, int) or abs(int(time.time()) - timestamp) > 180:
        raise ValueError("INTEROP_MANIFEST_EXPIRED")
    body = {k: v for k, v in document.items() if k != "signature"}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(
            bytes.fromhex(document["signature"]),
            b"IAOGPT_INTEROP_MANIFEST_V1\\x00" + canonical_json(body),
        )
    except Exception as exc:
        raise ValueError("INTEROP_MANIFEST_SIGNATURE_INVALID") from exc
    manifest = document.get("manifest")
    if (not isinstance(manifest, dict)
            or manifest.get("schema") != expected_manifest_schema):
        raise ValueError("INTEROP_MANIFEST_SCHEMA_INVALID")
    return manifest


def make_interoperability_stream_handler(host: Any, key: Ed25519PrivateKey,
                                         registry: InteroperabilityRegistry,
                                         *, consent: bool = False):
    """Create an inbound, identity-bound capability negotiation handler."""
    from omega.libp2p_federation import (
        _hello, _peer_text, _read_frame, _verify_document, _write_frame,
    )

    local_peer = _peer_text(host.get_id())
    local_manifest = build_capability_manifest(registry)

    async def handle(stream: Any) -> None:
        import trio
        try:
            with trio.fail_after(12):
                remote_peer = _peer_text(stream.muxed_conn.peer_id)
                hello = await _read_frame(stream)
                # A signed hello is only a request to negotiate wire formats;
                # it is not a membership grant or capability authorization.
                remote_identity = _verify_document(
                    hello, expected_peer_id=remote_peer, require_consent=False,
                )
            challenge = secrets.token_hex(32)
            await _write_frame(stream, _hello(
                key, local_peer, ["interop.negotiate"], challenge,
                challenge=hello["nonce"], consent=bool(consent),
            ))
            with trio.fail_after(12):
                request = await _read_frame(stream)
            remote_manifest = _verify_signed_manifest(
                request, remote_identity["public_key"],
                expected_sender=remote_peer, expected_recipient=local_peer,
            )
            agreed = negotiate_capabilities(local_manifest, remote_manifest)
            response = _signed_manifest(
                key, sender_peer_id=local_peer, recipient_peer_id=remote_peer,
                manifest={
                    "schema": "IAOGPT_INTEROP_NEGOTIATION_V1",
                    "local": local_manifest,
                    "remote": remote_manifest,
                    "agreed": agreed,
                },
            )
            await _write_frame(stream, response)
        except Exception as exc:
            code = str(exc) if isinstance(exc, ValueError) else "INTEROP_NEGOTIATION_REJECTED"
            try:
                await _write_frame(stream, {"type": "error", "code": code[:96]})
            except Exception:
                pass
        finally:
            try:
                await stream.close()
            except Exception:
                pass

    return handle


def register_interoperability_protocol(host: Any, key: Ed25519PrivateKey,
                                       registry: InteroperabilityRegistry = DEFAULT_REGISTRY,
                                       *, consent: bool = False) -> None:
    """Register protocol negotiation on an existing authenticated libp2p host."""
    host.set_stream_handler(
        INTEROP_PROTOCOL_ID,
        make_interoperability_stream_handler(host, key, registry, consent=consent),
    )


async def run_interoperability_negotiation_cycle(
    peers: Any,
    *,
    negotiate: Callable[[Any], Any],
    consent: bool = False,
    limit: int = 4,
) -> dict[str, Any]:
    """Run a bounded, failure-isolated batch of signed peer negotiations."""
    if consent is not True:
        return {
            "status": "DISABLED_LOCAL_CONSENT_REQUIRED",
            "attempted": 0, "verified": 0, "failed": 0, "results": [],
        }
    if not callable(negotiate):
        raise ValueError("INTEROP_NEGOTIATION_CALLBACK_REQUIRED")
    if (not isinstance(limit, int) or isinstance(limit, bool)
            or not 1 <= limit <= 16):
        raise ValueError("INTEROP_NEGOTIATION_LIMIT_INVALID")
    candidates = list(peers)[:limit]
    results = []
    for peer in candidates:
        peer_id = str(peer)
        try:
            outcome = await negotiate(peer)
            if (not isinstance(outcome, dict)
                    or outcome.get("status") != "SIGNED_INTEROPERABILITY_NEGOTIATION_VERIFIED"):
                raise ValueError("INTEROP_NEGOTIATION_RESULT_UNVERIFIED")
            results.append({
                "peer_id": peer_id,
                "status": "SIGNED_INTEROPERABILITY_NEGOTIATION_VERIFIED",
                "agreed": outcome.get("agreed", {}),
            })
        except Exception as exc:
            results.append({
                "peer_id": peer_id,
                "status": "FAILED",
                "reason": (str(exc) or type(exc).__name__)[:160],
            })
    verified = sum(
        item["status"] == "SIGNED_INTEROPERABILITY_NEGOTIATION_VERIFIED"
        for item in results
    )
    failed = len(results) - verified
    status = (
        "VERIFIED" if results and failed == 0
        else "PARTIAL" if verified
        else "NO_VERIFIED_NEGOTIATIONS"
    )
    return {
        "status": status, "attempted": len(results),
        "verified": verified, "failed": failed, "results": results,
    }


async def negotiate_interoperability(host: Any, peer_id: Any, key: Ed25519PrivateKey,
                                     registry: InteroperabilityRegistry = DEFAULT_REGISTRY,
                                     *, consent: bool = False) -> dict[str, Any]:
    """Negotiate signed local/remote manifests over an authenticated libp2p stream."""
    if consent is not True:
        raise ValueError("INTEROP_LOCAL_CONSENT_REQUIRED")
    from omega.libp2p_federation import (
        _hello, _peer_text, _read_frame, _verify_document, _write_frame,
    )
    local_peer = _peer_text(host.get_id())
    remote_peer = _peer_text(peer_id)
    nonce = secrets.token_hex(32)
    stream = await host.new_stream(peer_id, [INTEROP_PROTOCOL_ID])
    try:
        await _write_frame(stream, _hello(
            key, local_peer, ["interop.negotiate"], nonce, consent=True,
        ))
        remote_hello = await _read_frame(stream)
        remote_identity = _verify_document(
            remote_hello,
            expected_peer_id=_peer_text(stream.muxed_conn.peer_id),
            expected_challenge=nonce,
        )
        if _peer_text(stream.muxed_conn.peer_id) != remote_peer:
            raise ValueError("INTEROP_DIALED_PEER_ID_MISMATCH")
        local_manifest = build_capability_manifest(registry)
        await _write_frame(stream, _signed_manifest(
            key, sender_peer_id=local_peer, recipient_peer_id=remote_peer,
            manifest=local_manifest,
        ))
        response = await _read_frame(stream)
        remote_manifest = _verify_signed_manifest(
            response, remote_identity["public_key"],
            expected_sender=remote_peer, expected_recipient=local_peer,
            expected_manifest_schema="IAOGPT_INTEROP_NEGOTIATION_V1",
        )
        agreed = negotiate_capabilities(local_manifest, remote_manifest.get("local", {}))
        if agreed != remote_manifest.get("agreed"):
            raise ValueError("INTEROP_NEGOTIATION_RESULT_MISMATCH")
        return {
            "peer_id": remote_peer,
            "status": "SIGNED_INTEROPERABILITY_NEGOTIATION_VERIFIED",
            "agreed": agreed,
        }
    finally:
        try:
            await stream.close()
        except Exception:
            pass
