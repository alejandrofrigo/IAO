"""Consent-gated E2E replication over the live libp2p host.

The SQLite journal owns durability and leases. This module owns the network
boundary: active bilateral admission, signed X25519 key binding, E2E envelopes,
remote durable receipt, and signature-verified acknowledgements.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from omega.federation_crypto import (
    EncryptedEnvelopeError,
    open_message,
    public_encryption_key,
    seal_message,
)
from omega.sovereign_peer_cycle import canonical, identity

REPLICATION_PROTOCOL_ID = "/iao/federation/replication/1.0.0"
REPLICATION_CAPABILITY = "federation.replication"
IDENTITY_DOMAIN = b"IAOGPT_REPLICATION_E2E_IDENTITY_V1\x00"
ACK_DOMAIN = b"IAOGPT_REPLICATION_E2E_ACK_V1\x00"
_EVENT_ID = re.compile(r"^[0-9a-f]{32}$")


class ReplicationTransportError(RuntimeError):
    """Transient libp2p stream failure; the leased event must remain pending."""


def _sign_document(key: Any, body: dict[str, Any], domain: bytes) -> dict[str, Any]:
    return {**body, "signature": key.sign(domain + canonical(body)).hex()}


def _verify_document(document: Any, public_hex: str, domain: bytes) -> dict[str, Any]:
    if not isinstance(document, dict) or not isinstance(document.get("signature"), str):
        raise ValueError("REPLICATION_SIGNED_DOCUMENT_INVALID")
    body = {name: value for name, value in document.items() if name != "signature"}
    try:
        public = bytes.fromhex(public_hex)
        signature = bytes.fromhex(document["signature"])
        Ed25519PublicKey.from_public_bytes(public).verify(signature, domain + canonical(body))
    except (ValueError, TypeError, InvalidSignature) as exc:
        raise ValueError("REPLICATION_DOCUMENT_SIGNATURE_INVALID") from exc
    return body


def enqueue_encrypted_event(
    journal: Any, *, transport_peer_id: str, sender_node_id: str,
    recipient_node_id: str, recipient_encryption_public_key: str,
    sender_signing_key: Any, payload: dict[str, Any], event_id: str | None = None,
) -> dict[str, Any]:
    """Seal and durably enqueue one event for a previously admitted recipient."""
    if event_id is None:
        event_id = secrets.token_hex(16)
    if not isinstance(event_id, str) or not _EVENT_ID.fullmatch(event_id):
        raise ValueError("REPLICATION_EVENT_ID_INVALID")
    if not isinstance(payload, dict):
        raise ValueError("REPLICATION_PAYLOAD_INVALID")
    if identity(sender_signing_key)[0] != sender_node_id:
        raise ValueError("REPLICATION_SENDER_IDENTITY_MISMATCH")
    plaintext = canonical({"event_id": event_id, "payload": payload})
    envelope = seal_message(
        plaintext, sender_id=sender_node_id, recipient_id=recipient_node_id,
        recipient_encryption_public_key=recipient_encryption_public_key,
        sender_signing_key=sender_signing_key, message_id=event_id,
    )
    encoded = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return journal.enqueue(transport_peer_id, encoded, event_id=event_id)


async def fetch_peer_encryption_key(
    host: Any, peer_id: Any, peer_ledger: Any, *, consent: bool,
) -> str:
    """Fetch a challenge-bound X25519 key signed by the admitted peer identity."""
    import trio
    from omega.libp2p_federation import _read_frame, _write_frame

    if consent is not True:
        raise ValueError("REPLICATION_LOCAL_CONSENT_REQUIRED")
    peer_text = str(peer_id)
    admission = peer_ledger.require_admitted(peer_text, REPLICATION_CAPABILITY)
    challenge = secrets.token_hex(32)
    stream = None
    try:
        with trio.fail_after(18):
            stream = await host.new_stream(peer_id, [REPLICATION_PROTOCOL_ID])
            if str(stream.muxed_conn.peer_id) != peer_text:
                raise ValueError("REPLICATION_TRANSPORT_PEER_MISMATCH")
            await _write_frame(stream, {
                "type": "replication.identity.request", "challenge": challenge,
            })
            response = await _read_frame(stream)
        body = _verify_document(response, admission["public_key"], IDENTITY_DOMAIN)
        now = int(time.time())
        if (
            body.get("type") != "replication.identity"
            or body.get("peer_id") != peer_text
            or body.get("node_id") != admission["node_id"]
            or body.get("public_key") != admission["public_key"]
            or body.get("challenge") != challenge
            or not isinstance(body.get("issued_at"), int)
            or abs(now - body["issued_at"]) > 180
            or not isinstance(body.get("expires_at"), int)
            or body["expires_at"] <= now
            or body["expires_at"] - body["issued_at"] > 300
            or not isinstance(body.get("encryption_public_key"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", body["encryption_public_key"])
        ):
            raise ValueError("REPLICATION_IDENTITY_BINDING_INVALID")
        return body["encryption_public_key"]
    finally:
        if stream is not None:
            try:
                await stream.close()
            except Exception:
                pass


def make_replication_stream_handler(
    host: Any, signing_key: Any, encryption_key: Any, journal: Any,
    peer_ledger: Any, *, consent: bool = False,
):
    """Create the inbound handler; no data is stored before E2E verification."""
    from omega.libp2p_federation import _read_frame, _write_frame

    local_peer_id = str(host.get_id())
    local_node_id, local_public_key = identity(signing_key)
    local_encryption_public_key = public_encryption_key(encryption_key)

    async def handle(stream: Any) -> None:
        import trio
        try:
            with trio.fail_after(15):
                remote_peer_id = str(stream.muxed_conn.peer_id)
                request = await _read_frame(stream)
            if consent is not True:
                raise ValueError("REPLICATION_LOCAL_CONSENT_DISABLED")
            admission = peer_ledger.require_admitted(
                remote_peer_id, REPLICATION_CAPABILITY,
            )
            if request.get("type") == "replication.identity.request":
                challenge = request.get("challenge")
                if not isinstance(challenge, str) or not re.fullmatch(r"[0-9a-f]{64}", challenge):
                    raise ValueError("REPLICATION_IDENTITY_CHALLENGE_INVALID")
                now = int(time.time())
                body = {
                    "type": "replication.identity", "peer_id": local_peer_id,
                    "node_id": local_node_id, "public_key": local_public_key,
                    "encryption_public_key": local_encryption_public_key,
                    "challenge": challenge, "issued_at": now, "expires_at": now + 120,
                }
                await _write_frame(stream, _sign_document(signing_key, body, IDENTITY_DOMAIN))
                return
            if request.get("type") != "replication.envelope":
                raise ValueError("REPLICATION_REQUEST_TYPE_UNSUPPORTED")
            envelope = request.get("envelope")
            if not isinstance(envelope, dict):
                raise ValueError("REPLICATION_ENVELOPE_INVALID")
            if (
                envelope.get("from") != admission["node_id"]
                or envelope.get("to") != local_node_id
                or not isinstance(envelope.get("message_id"), str)
                or not _EVENT_ID.fullmatch(envelope["message_id"])
            ):
                raise ValueError("REPLICATION_ENVELOPE_PEER_BINDING_INVALID")
            encoded = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
            plaintext = open_message(
                envelope, expected_sender_id=admission["node_id"],
                expected_recipient_id=local_node_id,
                sender_signing_public_key=bytes.fromhex(admission["public_key"]),
                recipient_encryption_private_key=encryption_key,
            )
            decoded = json.loads(plaintext.decode("utf-8"))
            if (
                not isinstance(decoded, dict) or set(decoded) != {"event_id", "payload"}
                or decoded.get("event_id") != envelope["message_id"]
                or not isinstance(decoded.get("payload"), dict)
            ):
                raise ValueError("REPLICATION_PLAINTEXT_SCHEMA_INVALID")
            event_id = decoded["event_id"]
            payload = decoded["payload"]
            if payload.get("kind") == "iaogpt.federated-memory.event.v1":
                from omega.federated_memory_sync import MEMORY_CAPABILITY
                peer_ledger.require_admitted(remote_peer_id, MEMORY_CAPABILITY,
                                             expected_public_key=admission["public_key"])
            journal.record_inbound(
                remote_peer_id, event_id, encoded, plaintext_payload=plaintext,
            )
            body = {
                "type": "replication.ack", "event_id": event_id,
                "sender_peer_id": local_peer_id, "recipient_peer_id": remote_peer_id,
                "envelope_sha256": hashlib.sha256(encoded).hexdigest(),
                "received_at": int(time.time()), "nonce": secrets.token_hex(32),
            }
            await _write_frame(stream, _sign_document(signing_key, body, ACK_DOMAIN))
        except Exception as exc:
            code = str(exc) if isinstance(exc, (ValueError, EncryptedEnvelopeError)) else "REPLICATION_PEER_PROTOCOL_REJECTED"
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


def register_replication_protocol(
    host: Any, signing_key: Any, encryption_key: Any, journal: Any,
    peer_ledger: Any, *, consent: bool = False,
) -> None:
    host.set_stream_handler(
        REPLICATION_PROTOCOL_ID,
        make_replication_stream_handler(
            host, signing_key, encryption_key, journal, peer_ledger, consent=consent,
        ),
    )


async def run_replication_transport_cycle(
    host: Any, *, local_node_id: str, signing_key: Any, journal: Any,
    peer_ledger: Any, peers: dict[str, Any], consent: bool,
    max_peers: int = 4, max_events_per_peer: int = 8,
) -> dict[str, Any]:
    """Lease, send, verify signed receipts, and ack; disconnected work stays pending."""
    import trio
    from omega.libp2p_federation import _read_frame, _write_frame

    result = {
        "enabled": bool(consent), "protocol": REPLICATION_PROTOCOL_ID,
        "leased": 0, "delivered": 0, "retry_scheduled": 0,
        "rejected": 0, "peers_attempted": 0,
    }
    if consent is not True:
        result["status"] = "DISABLED_LOCAL_CONSENT_REQUIRED"
        return result
    if identity(signing_key)[0] != local_node_id:
        result["status"] = "LOCAL_IDENTITY_MISMATCH"
        result["rejected"] = 1
        return result
    for peer_text, peer_id in list(peers.items())[:max_peers]:
        try:
            admission = peer_ledger.require_admitted(peer_text, REPLICATION_CAPABILITY)
        except ValueError:
            continue
        leases = journal.lease_batch(peer_text, limit=max_events_per_peer, lease_seconds=90)
        if not leases:
            continue
        result["peers_attempted"] += 1
        result["leased"] += len(leases)
        # The remote endpoint must prove its current consent on this cycle too.
        # A local cached admission alone is never sufficient to transmit.
        try:
            await fetch_peer_encryption_key(
                host, peer_id, peer_ledger, consent=consent,
            )
        except Exception:
            for pending in leases:
                try:
                    journal.defer(
                        peer_text, pending["event_id"], pending["lease_token"],
                        retryable=True,
                    )
                    result["retry_scheduled"] += 1
                except Exception:
                    result["rejected"] += 1
            continue
        for item in leases:
            stream = None
            try:
                current_admission = peer_ledger.require_admitted(
                    peer_text, REPLICATION_CAPABILITY,
                )
                if (
                    current_admission["node_id"] != admission["node_id"]
                    or current_admission["public_key"] != admission["public_key"]
                ):
                    raise ValueError("REPLICATION_PEER_ADMISSION_CHANGED")
                admission = current_admission
                envelope = json.loads(item["envelope"].decode("utf-8"))
                if (
                    not isinstance(envelope, dict)
                    or envelope.get("protocol") != "iao-federation-e2e"
                    or envelope.get("from") != local_node_id
                    or envelope.get("to") != admission["node_id"]
                    or envelope.get("message_id") != item["event_id"]
                ):
                    raise ValueError("REPLICATION_OUTBOX_ENVELOPE_BINDING_INVALID")
                with trio.fail_after(18):
                    try:
                        stream = await host.new_stream(peer_id, [REPLICATION_PROTOCOL_ID])
                    except Exception as exc:
                        raise ReplicationTransportError("REPLICATION_STREAM_OPEN_FAILED") from exc
                    if str(stream.muxed_conn.peer_id) != peer_text:
                        raise ValueError("REPLICATION_TRANSPORT_PEER_MISMATCH")
                    try:
                        await _write_frame(stream, {
                            "type": "replication.envelope", "envelope": envelope,
                        })
                        receipt = await _read_frame(stream)
                    except Exception as exc:
                        raise ReplicationTransportError("REPLICATION_STREAM_EXCHANGE_FAILED") from exc
                body = _verify_document(receipt, admission["public_key"], ACK_DOMAIN)
                now = int(time.time())
                if (
                    body.get("type") != "replication.ack"
                    or body.get("event_id") != item["event_id"]
                    or body.get("sender_peer_id") != peer_text
                    or body.get("recipient_peer_id") != str(host.get_id())
                    or body.get("envelope_sha256") != item["digest"]
                    or not isinstance(body.get("received_at"), int)
                    or abs(now - body["received_at"]) > 180
                    or not isinstance(body.get("nonce"), str)
                    or not re.fullmatch(r"[0-9a-f]{64}", body["nonce"])
                ):
                    raise ValueError("REPLICATION_SIGNED_ACK_BINDING_INVALID")
                # Keep the exact remote-signed receipt as durable, independently
                # verifiable evidence before marking the outbox event ACKED.
                journal.record_signed_receipt(peer_text, item["event_id"], receipt)
                journal.acknowledge(
                    peer_text, item["event_id"], item["lease_token"], item["digest"],
                )
                result["delivered"] += 1
            except Exception as exc:
                retryable = isinstance(exc, ReplicationTransportError) or not isinstance(
                    exc, (ValueError, EncryptedEnvelopeError),
                )
                try:
                    deferred = journal.defer(
                        peer_text, item["event_id"], item["lease_token"],
                        retryable=retryable,
                    )
                    if deferred["state"] == "PENDING":
                        result["retry_scheduled"] += 1
                    else:
                        result["rejected"] += 1
                except Exception:
                    result["rejected"] += 1
            finally:
                if stream is not None:
                    try:
                        await stream.close()
                    except Exception:
                        pass
    result["status"] = "ACTIVE" if result["delivered"] else (
        "PENDING_OR_NO_REACHABLE_ADMITTED_PEER" if result["leased"] else "IDLE_NO_PENDING_EVENTS"
    )
    return result
