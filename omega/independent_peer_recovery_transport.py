"""Live libp2p transport for signed, independent replica recovery."""
from __future__ import annotations

from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.independent_peer_recovery import (
    IndependentRecoveryProofStore, create_recovery_challenge,
    create_recovery_response, verify_challenge, verify_recovery_response,
)

RECOVERY_PROTOCOL_ID = "/iao/sovereign/recovery/1.0.0"
RECOVERY_CAPABILITY = "edge.shard.fetch"


def make_recovery_stream_handler(host: Any, key: Ed25519PrivateKey, ledger: Any,
                                 replication_registry: Any, *, consent: bool):
    from omega.libp2p_federation import _peer_text, _read_frame, _write_frame

    local_peer = _peer_text(host.get_id())

    async def handle(stream: Any) -> None:
        import trio
        try:
            with trio.fail_after(20):
                remote_peer = _peer_text(stream.muxed_conn.peer_id)
                request = await _read_frame(stream)
                if request.get("type") != "iao.recovery.challenge":
                    raise ValueError("IAO_RECOVERY_REQUEST_TYPE_INVALID")
                challenge = request.get("challenge")
                if consent is not True or replication_registry is None:
                    raise ValueError("IAO_RECOVERY_LOCAL_CONSENT_OR_STORAGE_REQUIRED")
                public_hex = challenge.get("requester_public_key") if isinstance(challenge, dict) else None
                admitted = ledger.require_admitted(
                    remote_peer, RECOVERY_CAPABILITY, expected_public_key=public_hex,
                )
                challenge_body = verify_challenge(
                    challenge, expected_requester_public_key=bytes.fromhex(admitted["public_key"]),
                )
                if challenge_body["requester_peer_id"] != remote_peer:
                    raise ValueError("IAO_RECOVERY_TRANSPORT_PEER_BINDING_INVALID")
                manifest = replication_registry.get_manifest(challenge_body["manifest_id"])
                index = challenge_body["shard_index"]
                if index >= manifest["shard_count"]:
                    raise ValueError("IAO_RECOVERY_SHARD_INDEX_INVALID")
                ciphertext = replication_registry.fetch_local(
                    challenge_body["manifest_id"], index,
                )
                response = create_recovery_response(
                    key, challenge, requester_public_key=bytes.fromhex(admitted["public_key"]),
                    responder_peer_id=local_peer, ciphertext=ciphertext,
                )
                await _write_frame(stream, {
                    "type": "iao.recovery.response", "response": response,
                })
        except Exception as exc:
            try:
                await _write_frame(stream, {
                    "type": "error",
                    "code": str(exc)[:96] if isinstance(exc, ValueError) else "IAO_RECOVERY_REJECTED",
                })
            except Exception:
                pass
        finally:
            try:
                await stream.close()
            except Exception:
                pass

    return handle


async def recover_shard_from_independent_peer(
    host: Any, peer_id: Any, key: Ed25519PrivateKey, ledger: Any, *,
    requester_peer_id: str, source_peer_id: str, manifest: dict[str, Any],
    shard_index: int, proof_store: IndependentRecoveryProofStore,
    source_unreachable_observed: bool, consent: bool,
) -> dict[str, Any]:
    """Fetch one shard from an admitted peer other than the unavailable source."""
    import hashlib
    from omega.edge_replication import EdgeShardReplicationRegistry
    from omega.libp2p_federation import _peer_text, _read_frame, _write_frame

    if consent is not True:
        raise ValueError("IAO_RECOVERY_LOCAL_CONSENT_REQUIRED")
    remote_peer = _peer_text(peer_id)
    if _peer_text(host.get_id()) != requester_peer_id:
        raise ValueError("IAO_RECOVERY_REQUESTER_TRANSPORT_BINDING_INVALID")
    if source_unreachable_observed is not True:
        raise ValueError("IAO_RECOVERY_SOURCE_UNREACHABILITY_NOT_OBSERVED")
    if remote_peer == source_peer_id or remote_peer == requester_peer_id:
        raise ValueError("IAO_RECOVERY_RESPONDER_NOT_INDEPENDENT")
    checked = ledger.require_admitted(remote_peer, RECOVERY_CAPABILITY)
    if not 0 <= shard_index < manifest["shard_count"]:
        raise ValueError("IAO_RECOVERY_SHARD_INDEX_INVALID")
    shard = manifest["shards"][shard_index]
    challenge = create_recovery_challenge(
        key, requester_peer_id=requester_peer_id, source_peer_id=source_peer_id,
        manifest_id=EdgeShardReplicationRegistry.manifest_id(manifest),
        shard_index=shard_index, shard_sha256=shard["sha256"],
        source_unreachable_observed=source_unreachable_observed,
    )
    stream = await host.new_stream(peer_id, [RECOVERY_PROTOCOL_ID])
    try:
        await _write_frame(stream, {"type": "iao.recovery.challenge", "challenge": challenge})
        reply = await _read_frame(stream)
        if reply.get("type") != "iao.recovery.response":
            raise ValueError(str(reply.get("code", "IAO_RECOVERY_REMOTE_REJECTED")))
        response = reply.get("response")
        ciphertext = verify_recovery_response(
            challenge, response,
            expected_requester_public_key=key.public_key().public_bytes_raw(),
            expected_responder_public_key=bytes.fromhex(checked["public_key"]),
            expected_requester_peer_id=requester_peer_id,
            expected_responder_peer_id=remote_peer,
        )
        if hashlib.sha256(ciphertext).hexdigest() != shard["sha256"]:
            raise ValueError("IAO_RECOVERY_SHARD_DIGEST_MISMATCH")
        proof = proof_store.record(
            challenge, response, requester_key=key,
            expected_responder_public_key=bytes.fromhex(checked["public_key"]),
            expected_responder_peer_id=remote_peer,
        )
        return {
            "status": "SIGNED_INDEPENDENT_RECOVERY_VERIFIED",
            "source_peer_id": source_peer_id, "responder_peer_id": remote_peer,
            "manifest_id": challenge["manifest_id"], "shard_index": shard_index,
            "ciphertext": ciphertext, "proof_id": proof["proof_id"],
        }
    finally:
        try:
            await stream.close()
        except Exception:
            pass


def register_recovery_protocol(host: Any, key: Ed25519PrivateKey, ledger: Any,
                               replication_registry: Any, *, consent: bool) -> None:
    host.set_stream_handler(
        RECOVERY_PROTOCOL_ID,
        make_recovery_stream_handler(
            host, key, ledger, replication_registry, consent=consent,
        ),
    )
