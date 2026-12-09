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
import json
import re
import secrets
import time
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
MAX_CAPABILITIES = 32
CAPABILITY_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,95}$")
REASONING_CAPABILITIES = frozenset({
    "llm.reasoning",
    "llm.openai_compatible.chat_completions",
})
ReasoningHandler = Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]



def is_public_dialable_multiaddr(value: Any, *, expected_peer_id: str | None = None) -> bool:
    """Allow only public IP/TCP addresses; reject DNS, private nets and relays."""
    if not isinstance(value, str) or not 1 <= len(value) <= 512:
        return False
    parts = value.strip("/").split("/")
    if len(parts) not in (4, 6):
        return False
    protocol, host, transport, port_text = parts[:4]
    if protocol not in {"ip4", "ip6"} or transport != "tcp":
        return False
    try:
        address = ipaddress.ip_address(host)
        port = int(port_text)
    except ValueError:
        return False
    if ((protocol == "ip4" and address.version != 4)
            or (protocol == "ip6" and address.version != 6)
            or not address.is_global or address.is_multicast
            or address.is_reserved or address.is_unspecified
            or not 1 <= port <= 65535):
        return False
    if len(parts) == 6:
        if parts[4] != "p2p" or not parts[5]:
            return False
        if expected_peer_id is not None and parts[5] != expected_peer_id:
            return False
    return True


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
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
    if not isinstance(values, (list, tuple)) or len(values) > MAX_CAPABILITIES:
        raise ValueError("P2P_CAPABILITY_MANIFEST_INVALID")
    clean = sorted(set(values))
    if any(not isinstance(item, str) or not CAPABILITY_RE.fullmatch(item)
           for item in clean):
        raise ValueError("P2P_CAPABILITY_MANIFEST_INVALID")
    return clean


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


def _verify_document(document: Any, *, expected_peer_id: str | None = None,
                     expected_challenge: str | None = None) -> dict[str, Any]:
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
    if expected_peer_id is not None and document.get("libp2p_peer_id") != expected_peer_id:
        raise ValueError("P2P_TRANSPORT_IDENTITY_MISMATCH")
    if expected_challenge is not None and document.get("challenge") != expected_challenge:
        raise ValueError("P2P_CHALLENGE_MISMATCH")
    if document.get("protocol") != "iaogpt-federation" or document.get("version") != 1:
        raise ValueError("P2P_PROTOCOL_VERSION_UNSUPPORTED")
    if document.get("consent") is not True:
        raise ValueError("P2P_REMOTE_CONSENT_MISSING")
    timestamp = document.get("timestamp")
    if (isinstance(timestamp, bool) or not isinstance(timestamp, (int, float))
            or abs(time.time() - float(timestamp)) > MAX_CLOCK_SKEW):
        raise ValueError("P2P_HANDSHAKE_TIMESTAMP_INVALID")
    nonce = document.get("nonce")
    if not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{64}", nonce):
        raise ValueError("P2P_HANDSHAKE_NONCE_INVALID")
    capabilities = _validated_capabilities(document.get("capabilities"))
    return {
        "node_id": node_id,
        "public_key": public_hex,
        "libp2p_peer_id": document["libp2p_peer_id"],
        "capabilities": capabilities,
        "consent": True,
        "verified": True,
        "transport": "libp2p",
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


def _hello(key: Ed25519PrivateKey, libp2p_peer_id: str,
           capabilities: list[str], nonce: str, *, challenge: str | None = None,
           consent: bool = True) -> dict[str, Any]:
    node_id, public_key = _node_identity(key)
    document = {
        "protocol": "iaogpt-federation",
        "version": 1,
        "node_id": node_id,
        "public_key": public_key,
        "libp2p_peer_id": libp2p_peer_id,
        "nonce": nonce,
        "timestamp": time.time(),
        "consent": consent is True,
        "capabilities": _validated_capabilities(capabilities),
        "lease_seconds": 3600,
    }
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


def make_local_gpt_reasoning_handler(model_adapter: Any, *, model_name: str | None = None) -> ReasoningHandler:
    """Adapt one node-local model adapter to the authenticated P2P reasoning callback.

    Pass a direct local adapter (for example OpenAIResponsesModelAdapter), never
    RouterModelAdapter: a router may call federation again and create recursion.
    """
    if model_adapter is None or not callable(getattr(model_adapter, "chat", None)):
        raise ValueError("P2P_LOCAL_MODEL_ADAPTER_REQUIRED")
    selected_model = (
        model_name or getattr(model_adapter, "model_id", None)
        or getattr(model_adapter, "model", None) or type(model_adapter).__name__
    )
    if not isinstance(selected_model, str) or not selected_model.strip():
        raise ValueError("P2P_LOCAL_MODEL_NAME_INVALID")

    async def handle(request: dict[str, Any]) -> dict[str, Any]:
        prompt = request.get("prompt") if isinstance(request, dict) else None
        if not isinstance(prompt, str) or not 1 <= len(prompt) <= 16000:
            raise ValueError("P2P_REASONING_PROMPT_INVALID")
        import trio
        answer = await trio.to_thread.run_sync(
            model_adapter.chat,
            [{"role": "user", "content": prompt}],
        )
        if not isinstance(answer, str) or not answer.strip():
            raise ValueError("P2P_LOCAL_MODEL_EMPTY_OUTPUT")
        return {"content": answer[:24000], "model": selected_model[:120], "usage": {}}

    return handle


def make_stream_handler(host: Any, key: Ed25519PrivateKey,
                        capabilities: list[str], *, consent: bool = False,
                        local_compute_opt_in: bool = False,
                        reasoning_handler: ReasoningHandler | None = None,
                        admission_registry: Any | None = None,
                        replication_registry: Any | None = None):
    """Build the inbound handler; callers register it with host.set_stream_handler."""
    local_capabilities = _validated_capabilities(capabilities)
    seen_request_nonces: dict[str, float] = {}

    async def handle(stream: Any) -> None:
        import trio
        try:
            with trio.fail_after(10):
                remote_transport_id = _peer_text(stream.muxed_conn.peer_id)
                hello = await _read_frame(stream)
                remote = _verify_document(hello, expected_peer_id=remote_transport_id)
            if hello.get("type") == "reasoning.request":
                # One-shot request/response variant used by the Rust/Android
                # request_response codec. The complete request is Ed25519-signed,
                # bound to this Noise-authenticated transport peer and nonce.
                request_id = hello.get("request_id")
                request_nonce = hello.get("nonce")
                valid_request_id = (
                    isinstance(request_id, str)
                    and re.fullmatch(r"[0-9a-f]{32}", request_id) is not None
                )
                if not valid_request_id:
                    await _write_frame(stream, {"type": "error", "code": "P2P_REQUEST_ID_INVALID"})
                    return
                now = time.time()
                for cached_nonce, cached_at in list(seen_request_nonces.items()):
                    if now - cached_at > MAX_CLOCK_SKEW:
                        del seen_request_nonces[cached_nonce]
                if request_nonce in seen_request_nonces:
                    code = "P2P_REQUEST_REPLAY"
                else:
                    if len(seen_request_nonces) >= 4096:
                        oldest_nonce = min(seen_request_nonces, key=seen_request_nonces.get)
                        del seen_request_nonces[oldest_nonce]
                    seen_request_nonces[request_nonce] = now
                    code = ""
                capability = hello.get("capability")
                prompt = hello.get("prompt")
                model = hello.get("model", "")
                if not code and consent is not True:
                    code = "LOCAL_CONSENT_DISABLED"
                if not code and local_compute_opt_in is not True:
                    code = "P2P_PROVIDER_COMPUTE_CONSENT_DISABLED"
                if not code and (
                    not isinstance(capability, str)
                    or capability not in REASONING_CAPABILITIES
                    or capability not in remote["capabilities"]
                    or capability not in local_capabilities
                    or reasoning_handler is None
                ):
                    code = "CAPABILITY_NOT_AVAILABLE"
                if not code and (
                    not isinstance(prompt, str) or not 1 <= len(prompt) <= 16000
                    or not isinstance(model, str) or len(model) > 120
                ):
                    code = "P2P_REASONING_REQUEST_INVALID"

                local_peer_id = _peer_text(host.get_id())
                local_node_id, local_public_key = _node_identity(key)
                if code:
                    response_document = {
                        "type": "reasoning.error",
                        "protocol": "iaogpt-federation",
                        "version": 1,
                        "node_id": local_node_id,
                        "public_key": local_public_key,
                        "libp2p_peer_id": local_peer_id,
                        "timestamp": int(time.time()),
                        "nonce": secrets.token_hex(32),
                        "request_nonce": request_nonce,
                        "consent": consent is True,
                        "capabilities": local_capabilities,
                        "lease_seconds": 3600,
                        "request_id": request_id,
                        "code": code,
                    }
                else:
                    result = reasoning_handler({
                        "prompt": prompt,
                        "model": model,
                        "request_id": request_id,
                        "remote_node_id": remote["node_id"],
                        "capability": capability,
                    })
                    if inspect.isawaitable(result):
                        with trio.fail_after(65):
                            result = await result
                    if not isinstance(result, dict):
                        raise ValueError("P2P_REASONING_HANDLER_INVALID_RESULT")
                    result_content = str(result.get("content", "")).strip()
                    if not 1 <= len(result_content) <= 24000:
                        raise ValueError("P2P_REASONING_RESPONSE_INVALID")
                    response_document = {
                        "type": "reasoning.response",
                        "protocol": "iaogpt-federation",
                        "version": 1,
                        "node_id": local_node_id,
                        "public_key": local_public_key,
                        "libp2p_peer_id": local_peer_id,
                        "timestamp": int(time.time()),
                        "nonce": secrets.token_hex(32),
                        "request_nonce": request_nonce,
                        "consent": consent is True,
                        "capabilities": local_capabilities,
                        "lease_seconds": 3600,
                        "request_id": request_id,
                        "result": result_content,
                        "model": str(result.get("model", ""))[:120],
                        "usage": {},
                    }
                await _write_frame(stream, _sign_document(key, response_document))
                return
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
            if request.get("type") in {"edge.shard.store", "edge.shard.fetch"}:
                operation = request.get("type")
                required_capability = "edge.shard.store" if operation.endswith("store") else "edge.shard.fetch"
                if (required_capability not in negotiated
                        or required_capability not in local_capabilities
                        or replication_registry is None):
                    await _write_frame(stream, {"type": "error", "code": "EDGE_REPLICATION_UNAVAILABLE"})
                    return
                if operation == "edge.shard.store":
                    manifest = request.get("manifest")
                    index = request.get("shard_index")
                    encoded = request.get("ciphertext")
                    if not isinstance(encoded, str):
                        raise ValueError("EDGE_SHARD_CIPHERTEXT_INVALID")
                    ciphertext = base64.b64decode(encoded, validate=True)
                    from omega.edge_replication import (
                        create_replica_receipt,
                        libp2p_peer_id_from_public_key,
                    )
                    local_peer_id = _peer_text(host.get_id())
                    expected_local_peer_id = libp2p_peer_id_from_public_key(
                        key.public_key().public_bytes(
                            serialization.Encoding.Raw,
                            serialization.PublicFormat.Raw,
                        )
                    )
                    if local_peer_id != expected_local_peer_id:
                        raise ValueError("EDGE_LOCAL_PEER_ID_KEY_MISMATCH")
                    stored = replication_registry.store_local_replica(
                        manifest, index, ciphertext, local_peer_id=local_peer_id,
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
            # The provider's own operator consent controls its inference
            # resources. A consumer is not required to donate CPU or memory.
            if local_compute_opt_in is not True:
                raise ValueError("P2P_PROVIDER_COMPUTE_CONSENT_DISABLED")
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
            request_id = request.get("request_id")
            if not isinstance(request_id, str) or re.fullmatch(r"[0-9a-f]{32}", request_id) is None:
                await _write_frame(stream, {"type": "error", "code": "P2P_REQUEST_ID_INVALID"})
                return
            result_content = str(result.get("content", "")).strip()
            if not 1 <= len(result_content) <= 24000:
                raise ValueError("P2P_REASONING_RESPONSE_INVALID")
            local_node_id, local_public_key = _node_identity(key)
            safe_result = {
                "type": "reasoning.response",
                "protocol": "iaogpt-federation",
                "version": 1,
                "node_id": local_node_id,
                "public_key": local_public_key,
                "libp2p_peer_id": local_peer_id,
                "timestamp": int(time.time()),
                "nonce": secrets.token_hex(32),
                "consent": consent is True,
                "capabilities": local_capabilities,
                "lease_seconds": 3600,
                "request_id": request_id,
                "result": result_content,
                "model": str(result.get("model", ""))[:120],
                "usage": {},
            }
            await _write_frame(stream, _sign_document(key, safe_result))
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
        verified_response = _verify_document(
            response, expected_peer_id=_peer_text(peer_id),
        )
        if (verified_response["node_id"] != attestation["node_id"]
                or verified_response["public_key"] != attestation["public_key"]
                or verified_response["libp2p_peer_id"] != attestation["libp2p_peer_id"]):
            raise ValueError("P2P_REASONING_RESPONSE_IDENTITY_MISMATCH")
        if not isinstance(response.get("result"), str) or not response["result"].strip():
            raise ValueError("P2P_REASONING_RESPONSE_INVALID")
        return {"attestation": attestation, "response": response}
    finally:
        try:
            await stream.close()
        except Exception:
            pass


def register_protocol(host: Any, key: Ed25519PrivateKey,
                      capabilities: list[str], *, consent: bool = False,
                      local_compute_opt_in: bool = False,
                      reasoning_handler: ReasoningHandler | None = None,
                      admission_registry: Any | None = None,
                      replication_registry: Any | None = None) -> None:
    """Register /iao/federation/1.0.0 on a running libp2p host."""
    host.set_stream_handler(
        PROTOCOL_ID,
        make_stream_handler(
            host, key, capabilities, consent=consent,
            local_compute_opt_in=local_compute_opt_in,
            reasoning_handler=reasoning_handler,
            admission_registry=admission_registry,
            replication_registry=replication_registry,
        ),
    )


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


def require_active_compute_peer(attestation: dict[str, Any], admission_registry: Any) -> dict[str, Any]:
    """Require a current, explicitly compute-opted-in lease for remote reasoning."""
    if admission_registry is None:
        raise ValueError("P2P_REASONING_PEER_ADMISSION_REQUIRED")
    try:
        public = bytes.fromhex(attestation["public_key"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("P2P_REASONING_PEER_IDENTITY_INVALID") from exc
    if len(public) != 32:
        raise ValueError("P2P_REASONING_PEER_IDENTITY_INVALID")
    node_id = hashlib.sha256(public).hexdigest()
    admission = admission_registry.get(node_id)
    resources = admission.get("granted_resources", {}) if isinstance(admission, dict) else {}
    if (not isinstance(admission, dict)
            or admission.get("node_id") != node_id
            or admission.get("status") != "ACTIVE_LIMITED"
            or admission.get("role") not in {"compute", "hybrid"}
            or admission.get("lease_expires_at", 0) <= int(time.time())
            or admission.get("compute_opt_in") is not True
            or resources.get("cpu_percent", 0) < 1
            or resources.get("memory_bytes", 0) < 1):
        raise ValueError("P2P_REASONING_PEER_NOT_AUTHORIZED_FOR_COMPUTE")
    return admission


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
) -> dict[str, Any]:
    """Send ciphertext only to a peer with a current, locally recorded storage lease."""
    if not isinstance(ciphertext, bytes) or len(ciphertext) > MAX_FRAME:
        raise ValueError("P2P_EDGE_SHARD_SIZE_INVALID")
    stream, attestation = await open_verified_stream(
        host, peer_id, key, capabilities, consent=consent,
    )
    try:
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
) -> dict[str, Any]:
    """Fetch one ciphertext replica; this operation never decrypts the shard."""
    stream, attestation = await open_verified_stream(
        host, peer_id, key, capabilities, consent=consent,
    )
    try:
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
