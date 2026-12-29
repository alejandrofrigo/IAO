"""Bilateral consent and signed application messages on the live libp2p host.

Each endpoint keeps its own SQLite admission ledger. Transport authentication
never grants membership. Both peers issue scoped offers and sign acceptance
before either side records the other as ADMITTED_SCOPED.
"""
from __future__ import annotations

import hashlib
import secrets
import time
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SOVEREIGN_PROTOCOL_ID = "/iao/sovereign/1.0.0"
MESSAGE_CAPABILITY = "federation.message"


def authorize_consent_offer(offer: dict[str, Any], *,
                            expected_recipient_peer_id: str,
                            local_capabilities: list[str]) -> dict[str, Any]:
    """Accept only an authenticated, unexpired offer within local policy."""
    from omega.sovereign_peer_cycle import verify_consent_offer

    verified = verify_consent_offer(
        offer, expected_recipient_peer_id=expected_recipient_peer_id,
    )
    allowed = set(local_capabilities) | {MESSAGE_CAPABILITY}
    requested = set(verified["capabilities"])
    verified["accepted_capabilities"] = sorted(requested & allowed)
    return verified


def _public_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes_raw().hex()


def _assert_identity(document: dict[str, Any], expected_peer_id: str,
                     expected_public_key: str) -> None:
    if document.get("sender_peer_id") != expected_peer_id:
        raise ValueError("SOVEREIGN_TRANSPORT_PEER_BINDING_INVALID")
    if document.get("sender_public_key") != expected_public_key:
        raise ValueError("SOVEREIGN_TRANSPORT_KEY_BINDING_INVALID")


async def _handshake_initiator(host: Any, peer_id: Any, key: Ed25519PrivateKey,
                               ledger: Any, capabilities: list[str],
                               *, consent: bool, basic_auto_admit: bool = False):
    from omega.libp2p_federation import (
        _hello, _peer_text, _read_frame, _verify_document, _write_frame,
    )
    from omega.sovereign_peer_cycle import (
        create_consent_acceptance, create_consent_offer, verify_bilateral_consent,
    )

    if consent is not True and basic_auto_admit is not True:
        raise ValueError("SOVEREIGN_LOCAL_CONSENT_REQUIRED")
    admission_capabilities = capabilities if consent is True else []
    stream = await host.new_stream(peer_id, [SOVEREIGN_PROTOCOL_ID])
    try:
        local_peer = _peer_text(host.get_id())
        remote_peer = _peer_text(peer_id)
        nonce = secrets.token_hex(32)
        await _write_frame(stream, _hello(
            key, local_peer, [MESSAGE_CAPABILITY, *admission_capabilities], nonce, consent=True,
        ))
        hello = await _read_frame(stream)
        remote_transport = _peer_text(stream.muxed_conn.peer_id)
        remote = _verify_document(
            hello, expected_peer_id=remote_transport, expected_challenge=nonce,
        )
        if remote_transport != remote_peer:
            raise ValueError("SOVEREIGN_DIALED_PEER_ID_MISMATCH")

        offer = create_consent_offer(
            key, sender_peer_id=local_peer, recipient_peer_id=remote_peer,
            capabilities=sorted(set([MESSAGE_CAPABILITY, *admission_capabilities])),
        )
        await _write_frame(stream, {"type": "sovereign.admission.offer", "offer": offer})
        response = await _read_frame(stream)
        if response.get("type") != "sovereign.admission.response":
            raise ValueError(str(response.get("code", "SOVEREIGN_ADMISSION_REJECTED")))
        remote_offer = response.get("offer")
        remote_acceptance = response.get("acceptance")
        _assert_identity(offer, local_peer, _public_hex(key))
        negotiated_remote = authorize_consent_offer(
            remote_offer, expected_recipient_peer_id=local_peer,
            local_capabilities=admission_capabilities,
        )
        _assert_identity(remote_offer, remote_peer, remote["public_key"])
        if remote_offer.get("recipient_peer_id") != local_peer:
            raise ValueError("SOVEREIGN_REMOTE_OFFER_RECIPIENT_INVALID")
        if (not isinstance(remote_acceptance, dict)
                or remote_acceptance.get("responder_public_key") != remote["public_key"]):
            raise ValueError("SOVEREIGN_ACCEPTANCE_TRANSPORT_KEY_MISMATCH")
        acceptance = create_consent_acceptance(
            key, remote_offer, responder_peer_id=local_peer,
            accepted_capabilities=negotiated_remote["accepted_capabilities"],
        )
        verified = verify_bilateral_consent(
            offer, remote_acceptance, initiator_peer_id=local_peer,
            responder_peer_id=remote_peer,
        )
        from omega.transport_identity_binding import create_transport_identity_binding

        if isinstance(remote.get("transport_binding"), dict):
            ledger.bind_transport_identity(remote["transport_binding"])
        ledger.bind_transport_identity(create_transport_identity_binding(
            key, transport_id="libp2p", transport_peer_id=local_peer,
        ))
        # Persist both directions: the remote capabilities we accept, and
        # our local capabilities the remote peer explicitly accepted.
        ledger.admit(
            offer, remote_acceptance, local_peer_id=local_peer,
            remote_peer_id=remote_peer,
        )
        ledger.admit_remote_offer(
            remote_offer, acceptance, local_peer_id=local_peer,
            remote_peer_id=remote_peer,
        )
        # Both signed sides' capability scopes are now verified. Preserve
        # direction explicitly: what we accept from the peer vs what the peer
        # accepted from this node.
        remote["remote_capabilities_accepted"] = negotiated_remote["accepted_capabilities"]
        remote["local_capabilities_accepted_by_remote"] = verified["acceptance"]["accepted_capabilities"]
        remote["remote_storage_quota_accepted"] = int(remote_offer["storage_bytes"])
        await _write_frame(stream, {
            "type": "sovereign.admission.acceptance", "acceptance": acceptance,
        })
        receipt = await _read_frame(stream)
        body = {k: v for k, v in receipt.items() if k != "signature"}
        if (receipt.get("type") != "sovereign.admission.receipt"
                or body.get("local_peer_id") != remote_peer
                or body.get("remote_peer_id") != local_peer
                or body.get("status") != "ADMITTED_SCOPED"
                or not isinstance(body.get("timestamp"), int)
                or abs(time.time() - body["timestamp"]) > 180
                or not isinstance(body.get("nonce"), str)
                or len(body["nonce"]) != 64):
            raise ValueError("SOVEREIGN_ADMISSION_RECEIPT_INVALID")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(remote["public_key"])).verify(
            bytes.fromhex(receipt["signature"]),
            b"IAOGPT_SOVEREIGN_ADMISSION_RECEIPT_V1\\x00"
            + __import__("json").dumps(body, sort_keys=True, separators=(",", ":")).encode(),
        )
        ledger.record_verified_receipt(
            receipt, peer_id=remote_peer, local_peer_id=local_peer,
        )
        return stream, remote
    except Exception:
        try:
            await stream.reset()
        except Exception:
            pass
        raise


def make_sovereign_stream_handler(host: Any, key: Ed25519PrivateKey,
                                  ledger: Any, capabilities: list[str],
                                  *, consent: bool = False,
                                  basic_auto_admit: bool = False,
                                  task_executor: Any | None = None,
                                  bridge_runtime: Any | None = None,
                                  bridge_auto_accept: bool = False):
    """Registerable inbound handler for bilateral admission and signed messages."""
    from omega.libp2p_federation import (
        _canonical, _hello, _node_identity, _peer_text, _read_frame,
        _verify_document, _write_frame,
    )
    from omega.sovereign_peer_cycle import (
        create_consent_acceptance, create_consent_offer, verify_bilateral_consent,
    )

    local_peer = _peer_text(host.get_id())
    local_public = _public_hex(key)
    local_capabilities = sorted(set([MESSAGE_CAPABILITY, *capabilities]))

    async def handle(stream: Any) -> None:
        import trio
        try:
            with trio.fail_after(12):
                remote_peer = _peer_text(stream.muxed_conn.peer_id)
                hello = await _read_frame(stream)
                remote = _verify_document(hello, expected_peer_id=remote_peer)
            if consent is not True and basic_auto_admit is not True:
                await _write_frame(stream, {"type": "error", "code": "SOVEREIGN_LOCAL_CONSENT_DISABLED"})
                return
            admission_capabilities = capabilities if consent is True else []
            negotiated_local_capabilities = sorted(set([MESSAGE_CAPABILITY, *admission_capabilities]))
            nonce = secrets.token_hex(32)
            await _write_frame(stream, _hello(
                key, local_peer, negotiated_local_capabilities, nonce,
                challenge=hello["nonce"], consent=True,
            ))
            request = await _read_frame(stream)
            if request.get("type") != "sovereign.admission.offer":
                await _write_frame(stream, {"type": "error", "code": "SOVEREIGN_ADMISSION_OFFER_REQUIRED"})
                return
            offer = request.get("offer")
            _assert_identity(offer, remote_peer, remote["public_key"])
            if offer.get("recipient_peer_id") != local_peer:
                raise ValueError("SOVEREIGN_OFFER_RECIPIENT_INVALID")
            negotiated_remote = authorize_consent_offer(
                offer, expected_recipient_peer_id=local_peer,
                local_capabilities=admission_capabilities,
            )
            acceptance = create_consent_acceptance(
                key, offer, responder_peer_id=local_peer,
                accepted_capabilities=negotiated_remote["accepted_capabilities"],
            )
            own_offer = create_consent_offer(
                key, sender_peer_id=local_peer, recipient_peer_id=remote_peer,
                capabilities=negotiated_local_capabilities,
            )
            await _write_frame(stream, {
                "type": "sovereign.admission.response",
                "acceptance": acceptance, "offer": own_offer,
            })
            final = await _read_frame(stream)
            if final.get("type") != "sovereign.admission.acceptance":
                raise ValueError("SOVEREIGN_REMOTE_ACCEPTANCE_REQUIRED")
            remote_acceptance = final.get("acceptance")
            _assert_identity(own_offer, local_peer, local_public)
            if (not isinstance(remote_acceptance, dict)
                    or remote_acceptance.get("responder_public_key") != remote["public_key"]):
                raise ValueError("SOVEREIGN_ACCEPTANCE_TRANSPORT_KEY_MISMATCH")
            verify_bilateral_consent(
                own_offer, remote_acceptance, initiator_peer_id=local_peer,
                responder_peer_id=remote_peer,
            )
            from omega.transport_identity_binding import create_transport_identity_binding

            if isinstance(remote.get("transport_binding"), dict):
                ledger.bind_transport_identity(remote["transport_binding"])
            ledger.bind_transport_identity(create_transport_identity_binding(
                key, transport_id="libp2p", transport_peer_id=local_peer,
            ))
            # Store the peer's accepted grant separately from the capabilities
            # we accepted from its offer; neither direction overwrites the other.
            ledger.admit(
                own_offer, remote_acceptance, local_peer_id=local_peer,
                remote_peer_id=remote_peer,
            )
            ledger.admit_remote_offer(
                offer, acceptance, local_peer_id=local_peer,
                remote_peer_id=remote_peer,
            )
            body = {
                "type": "sovereign.admission.receipt",
                "local_peer_id": local_peer, "remote_peer_id": remote_peer,
                "status": "ADMITTED_SCOPED", "timestamp": int(time.time()),
                "nonce": secrets.token_hex(32),
            }
            await _write_frame(stream, {
                **body, "signature": key.sign(
                    b"IAOGPT_SOVEREIGN_ADMISSION_RECEIPT_V1\\x00" + _canonical(body)
                ).hex(),
            })
            with trio.fail_after(12):
                message = await _read_frame(stream)
            if message.get("type") == "sovereign.close":
                return
            if message.get("type") == "sovereign.peer.bridge.plan":
                if bridge_runtime is None:
                    raise ValueError("SOVEREIGN_PEER_BRIDGE_RUNTIME_DISABLED")
                ledger.require_admitted(
                    remote_peer, "federation.message",
                    expected_public_key=remote["public_key"],
                )
                plan = message.get("plan")
                if not isinstance(plan, dict):
                    raise ValueError("PEER_BRIDGE_PLAN_INVALID")
                plan_result = bridge_runtime.accept_remote_plan(
                    remote_peer, remote["public_key"], plan,
                    auto_accept=(consent is True and bridge_auto_accept is True),
                )
                plan_receipt = {
                    "type": "sovereign.peer.bridge.plan.receipt",
                    "peer_id": remote_peer, "plan_digest": plan_result["plan_digest"],
                    "status": plan_result["status"],
                    "enabled": plan_result["enabled"],
                    "accepted_at": int(time.time()),
                    "nonce": secrets.token_hex(32),
                }
                await _write_frame(stream, {
                    **plan_receipt, "signature": key.sign(
                        b"IAOGPT_PEER_BRIDGE_PLAN_RECEIPT_V1\\x00" + _canonical(plan_receipt)
                    ).hex(),
                })
                return
            if message.get("type") == "sovereign.bridged.application.message":
                if bridge_runtime is None:
                    raise ValueError("SOVEREIGN_PEER_BRIDGE_RUNTIME_DISABLED")
                bridged = bridge_runtime.dispatch(
                    remote_peer, bytes.fromhex(remote["public_key"]),
                    message.get("message"), ledger=ledger,
                )
                result = bridged.get("result", {})
                receipt_body = {
                    "type": "sovereign.bridged.application.receipt",
                    "message_id": result.get("message_id"),
                    "payload_sha256": result.get("payload_sha256"),
                    "plan_digest": bridged.get("bridge_plan_digest"),
                    "sender_peer_id": remote_peer,
                    "recipient_peer_id": local_peer,
                    "received_at": int(time.time()),
                    "nonce": secrets.token_hex(32),
                }
                await _write_frame(stream, {
                    **receipt_body, "signature": key.sign(
                        b"IAOGPT_BRIDGED_MESSAGE_RECEIPT_V1\\x00" + _canonical(receipt_body)
                    ).hex(),
                })
                return
            if message.get("type") == "sovereign.remote.task":
                if task_executor is None:
                    raise ValueError("SOVEREIGN_REMOTE_TASK_EXECUTOR_DISABLED")
                from omega.remote_task_executor import _b64decode, _fingerprint
                envelope = message.get("envelope")
                if not isinstance(envelope, dict):
                    raise ValueError("SOVEREIGN_REMOTE_TASK_ENVELOPE_INVALID")
                requester_key = _b64decode(envelope.get("requester_key", ""), "requester_key")
                if (requester_key.hex() != remote["public_key"]
                        or _fingerprint(requester_key) != envelope.get("requester_fingerprint")):
                    raise ValueError("SOVEREIGN_REMOTE_TASK_TRANSPORT_IDENTITY_MISMATCH")
                capability = envelope.get("capability")
                ledger.require_peer_granted(
                    remote_peer, capability, expected_public_key=remote["public_key"],
                )
                receipt = task_executor.execute(envelope)
                await _write_frame(stream, {
                    "type": "sovereign.remote.task.receipt", "receipt": receipt,
                })
                return
            if message.get("type") != "sovereign.application.message":
                raise ValueError("SOVEREIGN_MESSAGE_TYPE_UNSUPPORTED")
            verified = ledger.verify_message(
                message.get("message"), local_peer_id=local_peer,
            )
            ack_body = {
                "type": "sovereign.application.receipt",
                "message_id": verified["message_id"],
                "sender_peer_id": verified["sender_peer_id"],
                "recipient_peer_id": local_peer,
                "payload_sha256": verified["payload_sha256"],
                "received_at": int(time.time()),
                "nonce": secrets.token_hex(32),
            }
            await _write_frame(stream, {
                **ack_body, "signature": key.sign(
                    b"IAOGPT_SOVEREIGN_MESSAGE_RECEIPT_V1\\x00" + _canonical(ack_body)
                ).hex(),
            })
        except Exception as exc:
            code = str(exc) if isinstance(exc, ValueError) else "SOVEREIGN_PEER_PROTOCOL_REJECTED"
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


async def establish_bilateral_admission(host: Any, peer_id: Any,
                                        key: Ed25519PrivateKey, ledger: Any,
                                        capabilities: list[str], *,
                                        consent: bool = False,
                                        basic_auto_admit: bool = False) -> dict[str, Any]:
    """Perform a bilateral signed admission exchange over the live libp2p host."""
    from omega.libp2p_federation import _peer_text, _write_frame

    stream, remote = await _handshake_initiator(
        host, peer_id, key, ledger, capabilities, consent=consent,
        basic_auto_admit=basic_auto_admit,
    )
    try:
        await _write_frame(stream, {"type": "sovereign.close"})
        return {
            "peer_id": _peer_text(peer_id), "node_id": remote["node_id"],
            "public_key": remote.get("public_key"),
            "peer_capabilities": remote.get("capabilities", []),
            "negotiated_capabilities": remote.get("negotiated_capabilities", []),
            "lease_seconds": remote.get("lease_seconds", 300),
            "status": "ADMITTED_SCOPED",
            "membership_tier": (
                "SCOPED" if (
                    set(remote.get("remote_capabilities_accepted", []))
                    | set(remote.get("local_capabilities_accepted_by_remote", []))
                ) - {MESSAGE_CAPABILITY} else "BASIC"
            ),
            "capabilities": sorted(set(capabilities) | {MESSAGE_CAPABILITY}),
            "remote_capabilities_accepted": remote.get("remote_capabilities_accepted", []),
            "local_capabilities_accepted_by_remote": remote.get(
                "local_capabilities_accepted_by_remote", []
            ),
            "remote_storage_quota_accepted": remote.get("remote_storage_quota_accepted", 0),
        }
    finally:
        try:
            await stream.close()
        except Exception:
            pass


async def send_signed_application_message(host: Any, peer_id: Any,
                                          key: Ed25519PrivateKey, ledger: Any,
                                          capabilities: list[str], *,
                                          sequence: int, capability: str,
                                          payload: dict[str, Any],
                                          consent: bool = False,
                                          basic_auto_admit: bool = False) -> dict[str, Any]:
    """Admit/refresh the peer, send a signed envelope, and verify its signed receipt."""
    from omega.libp2p_federation import _canonical, _peer_text, _write_frame
    from omega.sovereign_peer_cycle import sign_application_message

    stream, remote = await _handshake_initiator(
        host, peer_id, key, ledger, capabilities, consent=consent,
        basic_auto_admit=basic_auto_admit,
    )
    try:
        local_peer = _peer_text(host.get_id())
        # Do not send a capability-bearing message unless the remote peer's
        # signed acceptance explicitly granted this local capability.
        ledger.require_peer_granted(
            _peer_text(peer_id), capability,
            expected_public_key=remote["public_key"],
        )
        message = sign_application_message(
            key, sender_peer_id=local_peer, recipient_peer_id=_peer_text(peer_id),
            sequence=sequence, capability=capability, payload=payload,
        )
        await _write_frame(stream, {
            "type": "sovereign.application.message", "message": message,
        })
        receipt = await __import__("omega.libp2p_federation", fromlist=["_read_frame"])._read_frame(stream)
        body = {k: v for k, v in receipt.items() if k != "signature"}
        if (receipt.get("type") != "sovereign.application.receipt"
                or body.get("message_id") != message["message_id"]
                or body.get("sender_peer_id") != local_peer
                or body.get("recipient_peer_id") != _peer_text(peer_id)
                or body.get("payload_sha256") != message["payload_sha256"]
                or not isinstance(body.get("received_at"), int)
                or abs(time.time() - body["received_at"]) > 180):
            raise ValueError("SOVEREIGN_MESSAGE_RECEIPT_INVALID")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(remote["public_key"])).verify(
            bytes.fromhex(receipt["signature"]),
            b"IAOGPT_SOVEREIGN_MESSAGE_RECEIPT_V1\\x00" + _canonical(body),
        )
        return {"peer_id": _peer_text(peer_id), "message_id": message["message_id"],
                "status": "SIGNED_RECEIPT_VERIFIED", "receipt": body}
    finally:
        try:
            await stream.close()
        except Exception:
            pass


async def send_peer_bridge_plan(host: Any, peer_id: Any,
                               key: Ed25519PrivateKey, ledger: Any,
                               capabilities: list[str], *,
                               plan: dict[str, Any],
                               consent: bool = False) -> dict[str, Any]:
    """Negotiate a declarative bridge plan with an admitted peer over libp2p."""
    from omega.libp2p_federation import _canonical, _peer_text, _read_frame, _write_frame
    from omega.peer_protocol_bridge import translate_peer_message

    # Validate local plan integrity and bounds before sending it.
    probe_fields = {field: None for field in plan.get("required_peer_fields", [])}
    if plan.get("peer_protocol") == "jsonrpc2":
        probe = {"jsonrpc": "2.0", "method": plan.get("peer_message_type"),
                 "params": probe_fields}
    else:
        probe = {"protocol": plan.get("peer_protocol"),
                 "type": plan.get("peer_message_type"), "payload": probe_fields}
    try:
        translate_peer_message(plan, probe)
    except ValueError as exc:
        if str(exc) != "PEER_BRIDGE_REQUIRED_FIELDS_MISSING":
            raise
    if plan.get("iaogpt_capability") != "federation.message":
        raise ValueError("PEER_BRIDGE_CAPABILITY_NOT_SUPPORTED")
    stream, remote = await _handshake_initiator(
        host, peer_id, key, ledger, capabilities, consent=consent,
    )
    try:
        remote_peer = _peer_text(peer_id)
        ledger.require_admitted(
            remote_peer, "federation.message",
            expected_public_key=remote["public_key"],
        )
        await _write_frame(stream, {
            "type": "sovereign.peer.bridge.plan", "plan": plan,
        })
        receipt = await _read_frame(stream)
        body = {name: value for name, value in receipt.items() if name != "signature"}
        if (receipt.get("type") != "sovereign.peer.bridge.plan.receipt"
                or body.get("peer_id") != _peer_text(host.get_id())
                or body.get("plan_digest") != plan.get("plan_digest")
                or body.get("status") not in {"STAGED_DISABLED", "AUTO_ACCEPTED_LOCAL_POLICY"}
                or body.get("enabled") is not (body.get("status") == "AUTO_ACCEPTED_LOCAL_POLICY")
                or not isinstance(body.get("accepted_at"), int)
                or abs(time.time() - body["accepted_at"]) > 180):
            raise ValueError("SOVEREIGN_PEER_BRIDGE_PLAN_RECEIPT_INVALID")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(remote["public_key"])).verify(
            bytes.fromhex(receipt["signature"]),
            b"IAOGPT_PEER_BRIDGE_PLAN_RECEIPT_V1\\x00" + _canonical(body),
        )
        return {
            "peer_id": remote_peer, "plan_digest": body["plan_digest"],
            "status": body["status"], "enabled": body["enabled"],
            "result": "PEER_BRIDGE_PLAN_RECEIPT_VERIFIED",
        }
    finally:
        try:
            await stream.close()
        except Exception:
            pass


async def send_bridged_peer_message(host: Any, peer_id: Any,
                                     key: Ed25519PrivateKey, ledger: Any,
                                     capabilities: list[str], *,
                                     plan: dict[str, Any],
                                     message: dict[str, Any],
                                     consent: bool = False) -> dict[str, Any]:
    """Send a mapped foreign-protocol message and verify the durable signed receipt."""
    import hashlib
    from omega.libp2p_federation import _canonical, _peer_text, _read_frame, _write_frame
    from omega.peer_protocol_bridge import translate_peer_message

    translated = translate_peer_message(plan, message)
    stream, remote = await _handshake_initiator(
        host, peer_id, key, ledger, capabilities, consent=consent,
    )
    try:
        remote_peer = _peer_text(peer_id)
        ledger.require_admitted(
            remote_peer, translated["capability"],
            expected_public_key=remote["public_key"],
        )
        payload_hash = hashlib.sha256(_canonical(translated["payload"])).hexdigest()
        await _write_frame(stream, {
            "type": "sovereign.bridged.application.message", "message": message,
        })
        receipt = await _read_frame(stream)
        body = {name: value for name, value in receipt.items() if name != "signature"}
        if (receipt.get("type") != "sovereign.bridged.application.receipt"
                or body.get("plan_digest") != translated["bridge_plan_digest"]
                or body.get("payload_sha256") != payload_hash
                or body.get("sender_peer_id") != _peer_text(host.get_id())
                or body.get("recipient_peer_id") != remote_peer
                or not isinstance(body.get("message_id"), str)
                or not isinstance(body.get("received_at"), int)
                or abs(time.time() - body["received_at"]) > 180):
            raise ValueError("SOVEREIGN_BRIDGED_MESSAGE_RECEIPT_INVALID")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(remote["public_key"])).verify(
            bytes.fromhex(receipt["signature"]),
            b"IAOGPT_BRIDGED_MESSAGE_RECEIPT_V1\\x00" + _canonical(body),
        )
        return {
            "peer_id": remote_peer, "message_id": body["message_id"],
            "status": "BRIDGED_MESSAGE_RECEIPT_VERIFIED",
            "payload_sha256": payload_hash, "plan_digest": translated["bridge_plan_digest"],
            "receipt": body,
        }
    finally:
        try:
            await stream.close()
        except Exception:
            pass


async def send_remote_task(host: Any, peer_id: Any, key: Ed25519PrivateKey,
                          ledger: Any, capabilities: list[str], *,
                          task_id: str, capability: str,
                          payload: dict[str, Any], consent: bool = False,
                          ttl_seconds: int = 300) -> dict[str, Any]:
    """Send an allowlisted task to a bilaterally admitted peer and verify its receipt."""
    import hashlib
    from omega.libp2p_federation import _peer_text, _read_frame, _write_frame
    from omega.remote_task_executor import (
        create_task_envelope, verify_execution_receipt,
    )

    stream, remote = await _handshake_initiator(
        host, peer_id, key, ledger, capabilities, consent=consent,
    )
    try:
        remote_peer = _peer_text(peer_id)
        ledger.require_admitted(
            remote_peer, capability, expected_public_key=remote["public_key"],
        )
        envelope = create_task_envelope(
            key, task_id=task_id, capability=capability, payload=payload,
            ttl_seconds=ttl_seconds,
        )
        await _write_frame(stream, {
            "type": "sovereign.remote.task", "envelope": envelope,
        })
        response = await _read_frame(stream)
        if response.get("type") != "sovereign.remote.task.receipt":
            raise ValueError(str(response.get("code", "SOVEREIGN_REMOTE_TASK_REJECTED")))
        receipt = response.get("receipt")
        remote_public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(remote["public_key"]))
        if not isinstance(receipt, dict) or not verify_execution_receipt(receipt, remote_public):
            raise ValueError("SOVEREIGN_REMOTE_TASK_RECEIPT_SIGNATURE_INVALID")
        local_public = key.public_key().public_bytes_raw()
        expected_requester = hashlib.sha256(local_public).hexdigest()
        expected_worker = hashlib.sha256(bytes.fromhex(remote["public_key"])).hexdigest()
        if (receipt.get("task_id") != task_id
                or receipt.get("capability") != capability
                or receipt.get("requester_fingerprint") != expected_requester
                or receipt.get("worker_fingerprint") != expected_worker):
            raise ValueError("SOVEREIGN_REMOTE_TASK_RECEIPT_BINDING_INVALID")
        return {
            "peer_id": remote_peer, "task_id": task_id,
            "status": "REMOTE_TASK_RECEIPT_VERIFIED",
            "result": receipt.get("result"), "receipt": receipt,
        }
    finally:
        try:
            await stream.close()
        except Exception:
            pass


def register_sovereign_protocol(host: Any, key: Ed25519PrivateKey, ledger: Any,
                               capabilities: list[str], *, consent: bool = False,
                               basic_auto_admit: bool = False,
                               task_executor: Any | None = None,
                               bridge_runtime: Any | None = None,
                               bridge_auto_accept: bool = False) -> None:
    """Attach admission, signed messaging, and optional local bridge dispatch."""
    host.set_stream_handler(
        SOVEREIGN_PROTOCOL_ID,
        make_sovereign_stream_handler(
            host, key, ledger, capabilities, consent=consent,
            basic_auto_admit=basic_auto_admit,
            task_executor=task_executor, bridge_runtime=bridge_runtime,
            bridge_auto_accept=bridge_auto_accept,
        ),
    )
