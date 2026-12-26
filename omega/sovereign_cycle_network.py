"""Opt-in live P2P execution stage for persistent sovereign peer runtimes.

The GitHub Actions discovery runner is ephemeral and must not impersonate a
persistent peer. A persistent node may autonomously admit BASIC message-only
members by bilateral signature; privileged scopes still require local consent.
"""
from __future__ import annotations

import base64
import hashlib
import os
import secrets
import time
from pathlib import Path
from typing import Any

from omega.libp2p_discovery import DEFAULT_BOOTSTRAP_PEER_IDS


def _enabled(value: str | None) -> bool:
    return isinstance(value, str) and value.strip().lower() in {"1", "true", "yes", "on"}


def execute_network_stage(
    discovery: dict[str, Any], *, environ: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run bounded bilateral admission and encrypted probe exchange with verified peers.

    This stage deliberately does not claim durable shard replication or
    source-loss recovery: the current sovereign stream protocol acknowledges
    signed application messages, not remote durable shard-store operations.
    """
    env = os.environ if environ is None else environ
    if not _enabled(env.get("IAO_P2P_PERSISTENT_RUNTIME")):
        return {
            "status": "SKIPPED_EPHEMERAL_RUNTIME",
            "reason": "PERSISTENT_PEER_RUNTIME_NOT_ATTESTED",
            "attempted": 0,
            "admitted": 0,
            "encrypted_probe_receipts": 0,
            "durable_replication_verified": False,
            "source_loss_recovery_verified": False,
        }
    local_consent = _enabled(env.get("IAO_LIBP2P_CONSENT"))
    basic_auto_admit = _enabled(env.get("IAO_LIBP2P_AUTO_ADMIT_BASIC", "true"))
    if not local_consent and not basic_auto_admit:
        return {
            "status": "BLOCKED_LOCAL_ADMISSION_POLICY_REQUIRED",
            "reason": "BASIC_AUTO_ADMISSION_AND_LOCAL_CONSENT_DISABLED",
            "attempted": 0,
            "admitted": 0,
            "encrypted_probe_receipts": 0,
            "durable_replication_verified": False,
            "source_loss_recovery_verified": False,
        }
    configured = env.get("IAO_STATE_DIR", "").strip()
    if not configured:
        return {
            "status": "BLOCKED_PERSISTENT_STATE_REQUIRED",
            "reason": "IAO_STATE_DIR_NOT_CONFIGURED",
            "attempted": 0,
            "admitted": 0,
            "encrypted_probe_receipts": 0,
            "durable_replication_verified": False,
            "source_loss_recovery_verified": False,
        }
    state = Path(configured).expanduser()
    if state.is_symlink() or (state.exists() and not state.is_dir()):
        return {
            "status": "BLOCKED_PERSISTENT_STATE_INVALID",
            "reason": "IAO_STATE_DIR_PATH_REFUSED",
            "attempted": 0,
            "admitted": 0,
            "encrypted_probe_receipts": 0,
            "durable_replication_verified": False,
            "source_loss_recovery_verified": False,
        }

    verified = discovery.get("verified_connections")
    if not isinstance(verified, list):
        verified = []
    candidates = []
    seen: set[str] = set()
    for item in verified:
        if not isinstance(item, dict):
            continue
        peer_id, address = item.get("peer_id"), item.get("multiaddr")
        if (not isinstance(peer_id, str) or not peer_id
                or not isinstance(address, str) or not address.startswith("/")
                or item.get("verification") != "LIBP2P_AUTHENTICATED_CONNECTION"
                or peer_id in DEFAULT_BOOTSTRAP_PEER_IDS or peer_id in seen):
            continue
        seen.add(peer_id)
        candidates.append({"peer_id": peer_id, "multiaddr": address})
    if not candidates:
        return {
            "status": "NO_AUTHENTICATED_DISCOVERY_CANDIDATES",
            "reason": "NO_VERIFIED_CONNECTIONS",
            "attempted": 0,
            "admitted": 0,
            "encrypted_probe_receipts": 0,
            "durable_replication_verified": False,
            "source_loss_recovery_verified": False,
        }

    try:
        import trio
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from libp2p import new_host
        from libp2p.identity_utils import (
            create_identity_from_seed, load_identity, save_identity,
        )
        from multiaddr import Multiaddr
        from omega.federation_identity import load_or_create_key
        from omega.libp2p_discovery import _load_or_create_identity
        from omega.sovereign_peer_cycle import SovereignPeerLedger
        from omega.sovereign_libp2p_transport import send_signed_application_message
        from omega.elastic_capacity import handshake_capacity
        from libp2p.tools.utils import info_from_p2p_addr
    except Exception as exc:
        return {
            "status": "BLOCKED_P2P_RUNTIME_UNAVAILABLE",
            "reason": type(exc).__name__,
            "attempted": 0,
            "admitted": 0,
            "encrypted_probe_receipts": 0,
            "durable_replication_verified": False,
            "source_loss_recovery_verified": False,
        }

    # No federation-wide peer ceiling exists. Bound only this cycle's work by
    # the local node's CPU/memory budget; later cycles continue with other peers.
    candidate_capacity = max(1, handshake_capacity())
    candidates = candidates[:candidate_capacity]
    p2p_state = state / "federation" / "libp2p"
    app_state = state / "federation"
    p2p_state.mkdir(parents=True, exist_ok=True)
    app_state.mkdir(parents=True, exist_ok=True)
    identity_path = p2p_state / "peer-identity.key"
    key_pair = _load_or_create_identity(
        identity_path, create_identity_from_seed, load_identity, save_identity,
    )
    app_key = load_or_create_key(state / "federation-node-ed25519.key")
    ledger = SovereignPeerLedger(app_state / "sovereign-peer-ledger.sqlite3")
    encryption_key = secrets.token_bytes(32)
    challenge = (
        b"IAOGPT_P2P_CYCLE_PROBE_V1\0"
        + secrets.token_bytes(32)
        + str(time.time_ns()).encode("ascii")
    )
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(encryption_key).encrypt(nonce, challenge, b"IAOGPT_P2P_CYCLE_PROBE_V1")
    encrypted_probe = {
        "schema": "IAOGPT_ENCRYPTED_P2P_CYCLE_PROBE_V1",
        "algorithm": "AES-256-GCM",
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "plaintext_sha256": hashlib.sha256(challenge).hexdigest(),
        "issued_at": int(time.time()),
        "durable_shard": False,
    }

    async def exchange() -> dict[str, Any]:
        host = new_host(key_pair=key_pair)
        admitted = 0
        receipts = 0
        outcomes = []
        async with host.run(listen_addrs=[]):
            for candidate in candidates:
                peer_id = candidate["peer_id"]
                try:
                    info = info_from_p2p_addr(Multiaddr(candidate["multiaddr"]))
                    if info.peer_id.pretty() != peer_id:
                        raise ValueError("P2P_CANDIDATE_IDENTITY_MISMATCH")
                    with trio.fail_after(8):
                        host.get_peerstore().add_addrs(info.peer_id, info.addrs, 300)
                        await host.connect(info)
                    result = await send_signed_application_message(
                        host, info.peer_id, app_key, ledger,
                        ["federation.message"],
                        sequence=time.time_ns(),
                        capability="federation.message",
                        payload=encrypted_probe,
                        consent=local_consent,
                        basic_auto_admit=basic_auto_admit,
                    )
                    if result.get("status") != "SIGNED_RECEIPT_VERIFIED":
                        raise ValueError("P2P_SIGNED_RECEIPT_NOT_VERIFIED")
                    admitted += 1
                    receipts += 1
                    outcomes.append({"peer_id": peer_id, "status": result["status"]})
                except Exception as exc:
                    outcomes.append({
                        "peer_id": peer_id,
                        "status": "REJECTED_OR_UNAVAILABLE",
                        "reason": (
                            str(exc)[:120]
                            if isinstance(exc, ValueError) else type(exc).__name__
                        ),
                    })
        return {"admitted": admitted, "receipts": receipts, "peers": outcomes}

    try:
        result = trio.run(exchange)
    except Exception as exc:
        return {
            "status": "PARTIAL_OR_BLOCKED",
            "reason": type(exc).__name__,
            "attempted": len(candidates),
            "admitted": 0,
            "encrypted_probe_receipts": 0,
            "durable_replication_verified": False,
            "source_loss_recovery_verified": False,
        }
    return {
        "status": "SIGNED_ENCRYPTED_PROBE_EXCHANGED" if result["receipts"] else "NO_PEER_ADMITTED",
        "attempted": len(candidates),
        "candidate_capacity": candidate_capacity,
        "membership_tier": "BASIC_MESSAGE_ONLY",
        "admission_policy": "BILATERAL_SIGNED_BASIC" if basic_auto_admit else "LOCAL_CONSENT",
        "admitted": result["admitted"],
        "encrypted_probe_receipts": result["receipts"],
        "peers": result["peers"],
        "probe_payload_is_synthetic": True,
        "durable_replication_verified": False,
        "source_loss_recovery_verified": False,
        "next_gate": "REMOTE_DURABLE_SHARD_STORE_AND_SOURCE_LOSS_RECOVERY",
    }
