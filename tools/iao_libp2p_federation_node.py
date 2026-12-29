#!/usr/bin/env python3
"""Persistent libp2p DHT node with native IAOGPT federation admission."""
from __future__ import annotations

import json
import os
import signal
import secrets
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from contextlib import AsyncExitStack

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from omega.federation_identity import load_or_create_key, public_identity  # noqa: E402
from omega.operator_control_identity import (  # noqa: E402
    load_or_create_operator_control_key, operator_control_identity,
)
from omega.sovereign_peer_cycle import SovereignPeerLedger, identity as sovereign_identity  # noqa: E402
from omega.sovereign_libp2p_transport import (  # noqa: E402
    SOVEREIGN_PROTOCOL_ID, register_sovereign_protocol,
    establish_bilateral_admission, send_signed_application_message,
    send_remote_task,
)
from omega.federation_evidence_inbox import FederationEvidenceInbox  # noqa: E402
from omega.federation_evidence_feed import import_public_feed  # noqa: E402
from omega.federation_gossipsub import (  # noqa: E402
    FederationGossipBus, extract_native_endpoint_candidates,
)
from omega.release_distribution import (  # noqa: E402
    ReleaseGossipBus, ReleaseRecordValidator, create_announcement,
    canonical as canonical_release_announcement,
)
from omega.mirror_receipts import MirrorReceiptGossipBus, MirrorReceiptValidator  # noqa: E402
from omega.federation_autoprogrammer import build_admission_autoprogramming_plan  # noqa: E402
from omega.federation_mesh_contract import symmetric_mesh_contract  # noqa: E402
from omega.federation_growth_controller import FederationGrowthController  # noqa: E402
from omega.remote_task_executor import RemoteTaskExecutor  # noqa: E402
from omega.peer_protocol_bridge_runtime import PeerProtocolBridgeRuntime  # noqa: E402
from omega.remote_task_runtime import (  # noqa: E402
    REMOTE_TASK_STATUS_CAPABILITY, build_status_task_result,
    record_verified_remote_task_receipt,
)
from omega.sovereign_epistemic_engine import SovereignEpistemicEngine  # noqa: E402
from omega.sovereign_digital_brain import SovereignDigitalBrain  # noqa: E402
from omega.federation_crypto import load_or_create_encryption_key  # noqa: E402
from omega.federation_replication import ReplicationJournal  # noqa: E402
from omega.federated_memory_sync import (
    MEMORY_CAPABILITY, build_federation_mesh_cycle, consume_memory_events,
    memory_sync_status, queue_memory_events,
)  # noqa: E402
from omega.federation_replication_transport import (  # noqa: E402
    REPLICATION_CAPABILITY, enqueue_encrypted_event, fetch_peer_encryption_key,
    register_replication_protocol, run_replication_transport_cycle,
)
from omega.sovereign_network_readiness import build_network_capability_contract  # noqa: E402
from omega.interoperability import (  # noqa: E402
    DEFAULT_REGISTRY as INTEROP_REGISTRY, build_capability_manifest,
    register_interoperability_protocol, run_interoperability_negotiation_cycle,
)
from omega.universal_peer_interop import (
    PeerTransportRegistry, register_all_peer_transport_adapters,
    communicate_with_peer,
)  # noqa: E402
from omega.libp2p_nat_traversal import configure_nat_traversal  # noqa: E402
from omega.onion_discovery import (  # noqa: E402
    build_onion_peer_multiaddr, build_peer_record_listen_addresses,
    fetch_onion_peer_feed,
)
from omega.onion_peer_tunnel import OnionPeerTunnelManager  # noqa: E402


def _safe_epistemic_status(engine):
    """Keep local epistemic telemetry failures isolated from federation cycles."""
    try:
        return engine.status()
    except Exception as error:
        return {
            "policy": "IAOGPT_SOVEREIGN_EPISTEMIC_ENGINE_V1",
            "status": "UNAVAILABLE",
            "error": f"{type(error).__name__}:{error}"[:160],
            "network_authority": "NONE",
        }


def _safe_brain_status(brain):
    """Keep local brain telemetry failures isolated from federation cycles."""
    try:
        return brain.status()
    except Exception as error:
        return {
            "policy": "IAOGPT_SOVEREIGN_DIGITAL_BRAIN_V1",
            "status": "UNAVAILABLE",
            "error": f"{type(error).__name__}:{error}"[:160],
            "network_authority": "NONE",
            "execution": "DISABLED",
        }
from omega.federation_cycle_evidence import evaluate_federation_cycle_evidence  # noqa: E402
from omega.federation_cycle_attestation import (  # noqa: E402
    build_cycle_attestation, persist_cycle_evidence,
)
from omega.independent_peer_recovery import IndependentRecoveryProofStore  # noqa: E402
from omega.independent_peer_recovery_transport import register_recovery_protocol  # noqa: E402
from omega.independent_recovery_cycle import run_independent_recovery_cycle  # noqa: E402
from omega.independent_source_loss_cycle import verify_source_loss_proof_inbox  # noqa: E402
from omega.peer_install_authorization import PeerInstallGrantStore  # noqa: E402
from omega.edge_admission import (  # noqa: E402
    EdgeAdmissionRegistry, create_resource_offer, MAX_STORAGE_BYTES,
)
from omega.edge_replication import EdgeShardReplicationRegistry, run_replication_job  # noqa: E402
from omega.persistent_independent_peers import PersistentIndependentPeerRegistry  # noqa: E402
from omega.admission_refresh import build_admission_refresh_batch  # noqa: E402
from omega.libp2p_discovery import (  # noqa: E402
    DEFAULT_BOOTSTRAP,
    MAX_BOOTSTRAP,
    _validate_bootstrap,
    _load_or_create_identity,
    _peer_record,
    persist_discovered_peers,
    load_persisted_peers,
    connect_discovered_peers,
    is_default_bootstrap_peer,
    bootstrap_fallback_addresses,
    build_multi_transport_listen_multiaddrs,
)
from omega.dht_record_store import (  # noqa: E402
    DurableDHTRecordStore,
    IAORecordValidator,
    create_signed_peer_record,
    validate_iao_peer_record,
    validate_native_endpoints,
)
from omega.libp2p_federation import (  # noqa: E402
    PROTOCOL_ID,
    _node_identity,
    is_public_dialable_multiaddr,
    open_verified_stream,
    register_protocol,
    store_shard_on_peer,
    PROMOTION_CAPABILITY,
    publish_promotion_attestation,
    publish_release_bundle,
    request_release_status,
    require_active_storage_peer,
    DISCOVERY_EVIDENCE_CAPABILITY,
    publish_discovery_evidence, submit_resource_offer,
)

from omega.elastic_capacity import peer_capacity, handshake_capacity  # noqa: E402
from omega.federation_autonomy_policy import basic_federation_admission_enabled  # noqa: E402

STOP = False
INTERVAL = max(60, min(int(os.environ.get("IAO_LIBP2P_INTERVAL_SECONDS", "60")), 3600))
PORT = max(1024, min(int(os.environ.get("IAO_LIBP2P_PORT", "4001")), 65535))
WEBSOCKET_PORT = int(os.environ.get("IAO_LIBP2P_WEBSOCKET_PORT", str(PORT + 1)))
# Rust/mobile and Python nodes share this application DHT namespace. The
# separate /ipfs DHT is discovery-only and never stores IAOGPT application data.
IAOGPT_DHT_PROTOCOL_PREFIX = "/iaogpt"
PUBLIC_DISCOVERY_DHT_PROTOCOL_PREFIX = "/ipfs"
CONSENT = os.environ.get("IAO_LIBP2P_CONSENT", "").strip().lower() in {"1", "true", "yes", "on"}
# BASIC admission runs unattended only after explicit local federation consent.
# Remote peers must still complete a fresh bilateral signed-consent handshake.
BASIC_AUTO_ADMIT = basic_federation_admission_enabled(os.environ)
# Optional protocol negotiation is an optimization, never a membership prerequisite.
PRE_ADMISSION_PREFLIGHT = os.environ.get("IAO_LIBP2P_PRE_ADMISSION_PREFLIGHT", "").strip().lower() in {"1", "true", "yes", "on"}
RELAY_HOP_OPT_IN = (
    CONSENT and os.environ.get("IAO_LIBP2P_RELAY_HOP_OPT_IN", "").strip().lower()
    in {"1", "true", "yes", "on"}
)
PEER_BRIDGE_AUTO_ACCEPT = (
    CONSENT and os.environ.get("IAO_PEER_BRIDGE_AUTO_ACCEPT", "").strip().lower()
    in {"1", "true", "yes", "on"}
)
EDGE_ADMISSION_OPT_IN = os.environ.get("IAO_EDGE_ADMISSION_ENABLED", "").strip().lower() in {"1", "true", "yes", "on"}
EDGE_REPLICATION_OPT_IN = os.environ.get("IAO_EDGE_REPLICATION_ENABLED", "").strip().lower() in {"1", "true", "yes", "on"}
EDGE_STORAGE_QUOTA_BYTES = int(os.environ.get("IAO_EDGE_STORAGE_QUOTA_BYTES", str(512 * 1024 * 1024)))
EDGE_STORAGE_QUOTA_SHARDS = int(os.environ.get("IAO_EDGE_STORAGE_QUOTA_SHARDS", "4096"))
EDGE_STORAGE_OFFER_BYTES = int(os.environ.get("IAO_EDGE_STORAGE_OFFER_BYTES", "0"))
EDGE_STORAGE_OFFER_LEASE_SECONDS = int(os.environ.get("IAO_EDGE_STORAGE_OFFER_LEASE_SECONDS", "86400"))
if not 1 <= EDGE_STORAGE_QUOTA_BYTES <= MAX_STORAGE_BYTES:
    raise RuntimeError("EDGE_STORAGE_QUOTA_BYTES_INVALID")
if not 1 <= EDGE_STORAGE_QUOTA_SHARDS <= 1_000_000:
    raise RuntimeError("EDGE_STORAGE_QUOTA_SHARDS_INVALID")
if (EDGE_STORAGE_OFFER_BYTES < 0
        or EDGE_STORAGE_OFFER_BYTES > min(EDGE_STORAGE_QUOTA_BYTES, MAX_STORAGE_BYTES)):
    raise RuntimeError("EDGE_STORAGE_OFFER_EXCEEDS_LOCAL_QUOTA")
if EDGE_STORAGE_OFFER_BYTES and not (
        CONSENT and EDGE_ADMISSION_OPT_IN and EDGE_REPLICATION_OPT_IN):
    raise RuntimeError("EDGE_STORAGE_OFFER_REQUIRES_CONSENT_ADMISSION_AND_REPLICATION_OPT_IN")
if EDGE_STORAGE_OFFER_BYTES and not 60 <= EDGE_STORAGE_OFFER_LEASE_SECONDS <= 7 * 24 * 60 * 60:
    raise RuntimeError("EDGE_STORAGE_OFFER_LEASE_INVALID")
PEER_INSTALL_OPT_IN = os.environ.get("IAO_PEER_INSTALL_ENABLED", "").strip().lower() in {"1", "true", "yes", "on"}
REMOTE_TASK_EXECUTION_OPT_IN = os.environ.get("IAO_REMOTE_TASK_EXECUTION_OPT_IN", "").strip().lower() in {"1", "true", "yes", "on"}

def _bootstrap_addresses_from_env(raw: str | None = None) -> list[str]:
    """Merge operator-supplied bootstrap peers with public defaults safely.

    IAO_LIBP2P_BOOTSTRAP_PEERS is a JSON array of libp2p multiaddrs. Entries
    are bounded and syntax-screened by the shared discovery validator; invalid
    JSON or values are ignored, never treated as trusted federation members.
    """
    if raw is None:
        raw = os.environ.get("IAO_LIBP2P_BOOTSTRAP_PEERS", "")
    configured: list[str] = []
    if raw.strip():
        try:
            parsed = json.loads(raw)
        except (TypeError, ValueError):
            parsed = []
        if isinstance(parsed, list):
            # Validate entries individually so malformed early values cannot
            # consume the shared validator's bounded slice and hide later peers.
            for candidate in parsed[: MAX_BOOTSTRAP * 8]:
                configured.extend(_validate_bootstrap([candidate]))
                if len(configured) >= MAX_BOOTSTRAP:
                    break
    merged: list[str] = []
    for address in [*configured, *DEFAULT_BOOTSTRAP]:
        if address not in merged:
            merged.append(address)
        if len(merged) >= MAX_BOOTSTRAP:
            break
    return merged


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _stop(signum, _frame):
    global STOP
    STOP = True


def _write_report(state: Path, report: dict) -> None:
    path = state / "federation" / "libp2p" / "federation-report.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        os.chmod(temporary, 0o600)
        json.dump(report, handle, ensure_ascii=False, sort_keys=True, indent=2)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    os.chmod(path, 0o600)
    try:
        persist_cycle_evidence(report, state)
        archive_error = path.parent / "cycle-evidence-archive-error.json"
        if archive_error.is_file() and not archive_error.is_symlink():
            archive_error.unlink()
    except Exception as error:
        # Archive failure is visible but must not terminate the live P2P loop.
        archive_error = path.parent / "cycle-evidence-archive-error.json"
        error_tmp = archive_error.with_suffix(".tmp")
        with error_tmp.open("w", encoding="utf-8") as handle:
            os.chmod(error_tmp, 0o600)
            json.dump({
                "cycle_id": report.get("cycle", {}).get("cycle_id"),
                "error": f"{type(error).__name__}:{error}"[:160],
            }, handle, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(error_tmp, archive_error)
        os.chmod(archive_error, 0o600)


def _rotating_handshake_batch(items, cursor: int, limit: int | None = None):
    """Select a fair batch sized to the local node's current resources."""
    if limit is None:
        limit = handshake_capacity()
    if not items or limit <= 0:
        return [], 0
    start = cursor % len(items)
    count = min(limit, len(items))
    ordered = items[start:] + items[:start]
    return ordered[:count], (start + count) % len(items)


def _prune_expired_verifications(verified: dict, *, now: float | None = None) -> int:
    """Drop expired trust leases; discovery alone never extends membership."""
    current = time.time() if now is None else now
    expired = [
        peer for peer, record in verified.items()
        if not isinstance(record, dict)
        or not isinstance(record.get("lease_expires_at"), (int, float))
        or record["lease_expires_at"] <= current
    ]
    for peer in expired:
        verified.pop(peer, None)
    return len(expired)


def _build_persistent_dht(
    host, mode, store_dir: Path, dht_factory, *,
    protocol_prefix: str = IAOGPT_DHT_PROTOCOL_PREFIX,
):
    """Construct the durable DHT on the shared IAOGPT protocol namespace."""
    store_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    return dht_factory(
        host,
        mode,
        enable_random_walk=True,
        persist_dir=str(store_dir),
        protocol_prefix=protocol_prefix,
    )

def _build_public_discovery_dht(host, client_mode, dht_factory):
    """Build the public discovery-only DHT; never use it for IAOGPT records."""
    return dht_factory(
        host,
        client_mode,
        enable_random_walk=True,
        protocol_prefix=PUBLIC_DISCOVERY_DHT_PROTOCOL_PREFIX,
    )


async def _run():
    import trio
    from multiaddr import Multiaddr
    from libp2p import new_host
    from libp2p.crypto.x25519 import create_new_key_pair as create_new_x25519_key_pair
    from libp2p.security.noise.transport import (
        PROTOCOL_ID as NOISE_PROTOCOL_ID,
        Transport as NoiseTransport,
    )
    from libp2p.identity_utils import (
        create_identity_from_seed, load_identity, save_identity,
    )
    from libp2p.kad_dht.kad_dht import DHTMode, KadDHT
    from libp2p.tools.anyio_service import background_trio_service
    from libp2p.tools.utils import info_from_p2p_addr

    state_root = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao")).expanduser()
    p2p_state = state_root / "federation" / "libp2p"
    p2p_state.mkdir(parents=True, exist_ok=True, mode=0o700)
    record_store = DurableDHTRecordStore(p2p_state / "dht-app-records.sqlite3")
    evidence_inbox = FederationEvidenceInbox(state_root / "federation" / "evidence-inbox.sqlite3")
    growth_controller = FederationGrowthController(
        state_root / "federation" / "growth-controller.sqlite3",
    )
    epistemic_engine = SovereignEpistemicEngine(
        state_root / "federation" / "epistemic-ledger.sqlite3",
    )
    digital_brain = SovereignDigitalBrain(
        state_root / "federation" / "digital-brain.sqlite3",
        epistemic=epistemic_engine,
    )
    sovereign_ledger = SovereignPeerLedger(
        state_root / "federation" / "sovereign-peer-ledger.sqlite3",
    )
    peer_bridge_runtime = PeerProtocolBridgeRuntime(
        state_root / "federation" / "peer-bridge.sqlite3",
    )
    attestation_outbox = state_root / "federation" / "promotions" / "attestation-outbox"
    attestation_outbox.mkdir(parents=True, exist_ok=True, mode=0o700)
    sent_attestations = attestation_outbox / "sent"
    sent_attestations.mkdir(parents=True, exist_ok=True, mode=0o700)
    identity_path = p2p_state / "peer-identity.key"
    key_pair = _load_or_create_identity(
        identity_path, create_identity_from_seed, load_identity, save_identity,
    )
    app_key = load_or_create_key(state_root / "federation-node-ed25519.key")
    operator_control_key = None
    local_operator_control_identity = None
    operator_control_key_error = None
    if CONSENT:
        try:
            operator_control_key = load_or_create_operator_control_key(state_root)
            local_operator_control_identity = operator_control_identity(operator_control_key)
        except (OSError, RuntimeError, ValueError) as operator_key_error:
            # Optional operator proof setup must not interrupt discovery or P2P cycles.
            operator_control_key = None
            local_operator_control_identity = None
            operator_control_key_error = type(operator_key_error).__name__
    encryption_key = load_or_create_encryption_key(
        state_root / "federation-node-x25519.key",
    )
    replication_journal = ReplicationJournal(
        state_root / "federation" / "replication.sqlite3",
    )
    # Advertise reasoning only when a local, configured model provider exists.
    # Federated peers are excluded here to prevent recursive relay loops.
    capabilities = ["federation.identity", "federation.capabilities", PROMOTION_CAPABILITY, DISCOVERY_EVIDENCE_CAPABILITY]
    MEMORY_SYNC_OPT_IN = (
        CONSENT and os.environ.get("IAO_FEDERATED_MEMORY_SYNC", "").strip().lower()
        in {"1", "true", "yes", "on"}
    )
    if MEMORY_SYNC_OPT_IN:
        capabilities.append(MEMORY_CAPABILITY)
    remote_task_executor = None
    if CONSENT and REMOTE_TASK_EXECUTION_OPT_IN:
        capabilities.append(REMOTE_TASK_STATUS_CAPABILITY)
        remote_task_executor = RemoteTaskExecutor(
            state_root / "federation" / "remote-tasks.sqlite3", app_key,
        )
        remote_task_executor.register(
            REMOTE_TASK_STATUS_CAPABILITY,
            lambda payload: build_status_task_result(
                payload, node_id=sovereign_identity(app_key)[0],
                capabilities=capabilities,
            ),
        )
    if CONSENT:
        capabilities.append(REPLICATION_CAPABILITY)
    install_grant_store = None
    if CONSENT and PEER_INSTALL_OPT_IN:
        install_grant_store = PeerInstallGrantStore(
            str(state_root / "federation" / "install-grants"), app_key,
        )
        capabilities.extend(["release.install", "release.receipt.read"])
    # Edge resource admission is a separate local opt-in. Discovery alone never exposes device resources.
    admission_registry = None
    if CONSENT and EDGE_ADMISSION_OPT_IN:
        admission_registry = EdgeAdmissionRegistry(state_root / "federation" / "edge-admission.sqlite3")
        capabilities.append("edge.resource.offer")
    replication_registry = None
    if CONSENT and EDGE_REPLICATION_OPT_IN:
        # The local publisher and this node share the same persistent signer.
        # Trust that local identity automatically; remote publisher keys remain
        # explicit, out-of-band pins supplied by the operator.
        trusted_keys = {
            app_key.public_key().public_bytes_raw(),
        }
        trust_values = [
            value.strip()
            for value in os.environ.get("IAO_EDGE_SIGNER_TRUST_KEYS", "").split(",")
            if value.strip()
        ]
        for value in trust_values:
            try:
                public_key = bytes.fromhex(value)
            except ValueError as exc:
                raise RuntimeError("EDGE_SIGNER_TRUST_KEY_INVALID_HEX") from exc
            if len(public_key) != 32:
                raise RuntimeError("EDGE_SIGNER_TRUST_KEY_INVALID_LENGTH")
            trusted_keys.add(public_key)
        replication_registry = EdgeShardReplicationRegistry(
            state_root / "federation" / "edge-replicas",
            max_bytes=EDGE_STORAGE_QUOTA_BYTES,
            max_shards=EDGE_STORAGE_QUOTA_SHARDS,
            signer_trust=trusted_keys,
        )
        capabilities.extend(["edge.shard.store", "edge.shard.fetch"])
    reasoning_handler = None
    try:
        from omega.llm_router import providers as load_providers, synthesize
        local_providers = [
            item for item in load_providers()
            if isinstance(item, dict)
            and item.get("transport") not in {
                "federation-pinned-https", "federation-libp2p",
            }
        ]
        if local_providers:
            capabilities.append("llm.reasoning")

            async def reasoning_handler(request):
                prompt = request.get("prompt", "")
                result = await trio.to_thread.run_sync(
                    lambda: synthesize(
                        [{"role": "user", "content": prompt}], timeout=55,
                    )
                )
                identity = result.get("model_identity", {})
                return {
                    "content": result.get("reply", ""),
                    "model": identity.get("upstream_model")
                    or identity.get("configured_model")
                    or "configured-local-provider",
                }
    except Exception:
        reasoning_handler = None
    local_reasoning_available = reasoning_handler is not None
    # Require the authenticated Noise secure channel explicitly. Do not
    # negotiate an insecure fallback for federation or replication streams.
    noise_key_pair = create_new_x25519_key_pair()
    noise_transport = NoiseTransport(
        libp2p_keypair=key_pair,
        noise_privkey=noise_key_pair.private_key,
        early_data=None,
    )
    host = new_host(
        key_pair=key_pair,
        sec_opt={NOISE_PROTOCOL_ID: noise_transport},
        enable_tcp=True,
        enable_quic=True,
        enable_websocket=True,
    )
    # NAT traversal is a connectivity layer only; it cannot grant membership.
    # Relay HOP consumes operator bandwidth and therefore needs a separate opt-in.
    nat_traversal = None
    nat_traversal_error = None
    try:
        nat_traversal = configure_nat_traversal(
            host, allow_hop=RELAY_HOP_OPT_IN,
        )
    except Exception as nat_error:
        nat_traversal_error = f"{type(nat_error).__name__}:{nat_error}"[:160]
    gossip_bus = None
    gossip_bus_error = None
    release_bus = None
    release_bus_error = None
    mirror_receipt_bus = None
    mirror_receipt_bus_error = None
    try:
        gossip_bus = FederationGossipBus(host, evidence_inbox)
    except Exception as gossip_error:
        gossip_bus_error = f"{type(gossip_error).__name__}:{gossip_error}"[:160]
    try:
        release_bus = (
            ReleaseGossipBus(
                host, str(state_root / "federation" / "releases" / "inbox.sqlite3"),
                pubsub=gossip_bus.pubsub,
            ) if gossip_bus is not None else None
        )
    except Exception as release_error:
        release_bus_error = f"{type(release_error).__name__}:{release_error}"[:160]
    try:
        mirror_receipt_bus = (
            MirrorReceiptGossipBus(
                state_root / "federation" / "releases" / "inbox.sqlite3",
                pubsub=gossip_bus.pubsub,
            ) if gossip_bus is not None else None
        )
    except Exception as mirror_receipt_error:
        mirror_receipt_bus_error = f"{type(mirror_receipt_error).__name__}:{mirror_receipt_error}"[:160]
    register_protocol(
        host, app_key, capabilities, consent=CONSENT,
        reasoning_handler=reasoning_handler,
        admission_registry=admission_registry,
        replication_registry=replication_registry,
        promotion_inbox=state_root / "federation" / "promotions" / "inbox",
        install_grant_store=install_grant_store,
        install_state_dir=state_root,
        evidence_inbox=evidence_inbox,
        sovereign_ledger=sovereign_ledger,
    )
    # Register the PR #247 bilateral consent/message ledger on the same live
    # libp2p host. The old protocol remains available for compatibility; no
    # discovery candidate is admitted by this registration alone.
    register_sovereign_protocol(
        host, app_key, sovereign_ledger, capabilities, consent=CONSENT,
        basic_auto_admit=BASIC_AUTO_ADMIT,
        task_executor=remote_task_executor,
        bridge_runtime=peer_bridge_runtime,
        bridge_auto_accept=PEER_BRIDGE_AUTO_ACCEPT,
    )
    register_interoperability_protocol(
        host, app_key, INTEROP_REGISTRY, consent=bool(CONSENT or BASIC_AUTO_ADMIT),
    )
    # Keep one local adapter registry; native transports are added here
    # without changing remote peers or disabling the sovereign protocol.
    # Attach the complete local transport registry at the actual persistent
    # libp2p runtime startup. All adapters share this host identity and signer;
    # optional dependencies remain lazy and no remote code is loaded.
    peer_transport_registry = register_all_peer_transport_adapters(
        PeerTransportRegistry(), host=host, local_peer_id=str(host.get_id()),
        signing_key=app_key, format_registry=INTEROP_REGISTRY,
    )
    iroh_adapter = peer_transport_registry.adapter_for("iroh")
    if iroh_adapter is not None:
        iroh_adapter.identity_path = state_root / "federation" / "iroh" / "endpoint.key"
    # Iroh is an optional, direct-first native endpoint. Do not bind a new
    # network listener unless the operator explicitly enables it.
    iroh_listener = None
    iroh_listener_status = {
        "enabled": False,
        "state": "DISABLED_BY_DEFAULT",
        "membership_granted": False,
        "discovery_published": False,
    }
    if os.environ.get("IAO_IROH_LISTENER_ENABLED", "").strip().lower() == "true":
        try:
            from omega.iroh_peer_transport import IrohPeerListener

            iroh_listener = IrohPeerListener(
                signing_key=app_key,
                format_registry=INTEROP_REGISTRY,
                identity_path=state_root / "federation" / "iroh" / "endpoint.key",
                local_handshake_consent=False,
                ledger=sovereign_ledger,
                capabilities=[],
                consent=CONSENT,
                basic_auto_admit=BASIC_AUTO_ADMIT,
            )
            iroh_ticket = await iroh_listener.start()
            if iroh_adapter is not None:
                iroh_adapter.endpoint_provider = iroh_listener
            iroh_listener_status = {
                "enabled": True,
                "state": "LISTENING",
                "node_id": iroh_listener.peer_id,
                "endpoint_id": iroh_listener.endpoint_id,
                "endpoint_ticket": iroh_ticket,
                "relay_mode": "EXPLICIT_MULTI_RELAY" if iroh_listener.relay_urls else "DIRECT_ONLY",
                "relay_count": len(iroh_listener.relay_urls),
                "membership_granted": False,
                "discovery_published": False,
                "note": "Ticket is included in signed DHT/GossipSub discovery; transport hello is not BASIC admission.",
            }
        except Exception as iroh_error:
            iroh_listener = None
            iroh_listener_status = {
                "enabled": True,
                "state": "START_FAILED",
                "reason": f"{type(iroh_error).__name__}:{iroh_error}"[:160],
                "membership_granted": False,
                "discovery_published": False,
            }
    register_replication_protocol(
        host, app_key, encryption_key, replication_journal, sovereign_ledger,
        consent=CONSENT,
    )
    # Independent recovery is a peer-to-peer extension of the live host. It is
    # exposed only when this node has explicitly enabled consent and shard
    # storage/fetch; no GitHub or coordinator path participates.
    recovery_proof_store = IndependentRecoveryProofStore(
        state_root / "federation" / "sovereign-peer-ledger.sqlite3",
    )
    if CONSENT and replication_registry is not None:
        register_recovery_protocol(
            host, app_key, sovereign_ledger, replication_registry, consent=CONSENT,
        )

    bootstrap_connected = 0
    persisted_peers = [
        record for record in load_persisted_peers(state_dir=p2p_state)
        if not is_default_bootstrap_peer(record["peer_id"])
    ]
    persistent_peer_registry = PersistentIndependentPeerRegistry(
        p2p_state / "independent-peers.json",
    )
    persistent_peer_registry_error = None
    try:
        persisted_independent_peers = persistent_peer_registry.load_verified()
    except Exception as registry_error:
        # A damaged local peer cache must not terminate the federation cycle.
        persisted_independent_peers = []
        persistent_peer_registry_error = f"{type(registry_error).__name__}:{registry_error}"[:160]
    persistent_independent_peer_connected = 0
    persisted_peer_connected = 0
    bootstrap_attempted = False
    verified = {}
    failed = {}
    handshake_cursor = 0
    discovery_connect_cursor = 0
    # Independent rotating cursors prevent early peers from monopolizing
    # application messaging, interoperability, task status, gossip and replicas.
    message_cursor = 0
    interop_cursor = 0
    task_cursor = 0
    gossip_cursor = 0
    replication_cursor = 0
    resource_offer_cursor = 0
    try:
        native_endpoint_cursor = record_store.get_cursor("native_endpoint_exchange")
        signed_record_gossip_cursor = record_store.get_cursor("signed_record_gossip")
    except Exception:
        native_endpoint_cursor = 0
        signed_record_gossip_cursor = 0
    listen_addrs = [
        Multiaddr(value) for value in build_multi_transport_listen_multiaddrs(
            PORT, websocket_port=WEBSOCKET_PORT,
        )
    ]
    async with host.run(listen_addrs=listen_addrs):
        # Reconnect first to peers whose signed identity and bilateral consent
        # were verified in a prior cycle. This local registry is not a relay,
        # coordinator, or shared authority; each node owns its own copy.
        connected_peer_ids = set()
        for record in persisted_independent_peers:
            for address in record["multiaddrs"]:
                if not is_public_dialable_multiaddr(
                    address, expected_peer_id=record["peer_id"],
                ):
                    continue
                try:
                    info = info_from_p2p_addr(Multiaddr(address))
                    host.get_peerstore().add_addrs(info.peer_id, info.addrs, 3600)
                    with trio.fail_after(8):
                        await host.connect(info)
                    persistent_independent_peer_connected += 1
                    connected_peer_ids.add(record["peer_id"])
                    break
                except Exception:
                    continue
        # Unverified DHT observations remain useful discovery candidates, but
        # they never suppress first-contact discovery or count as independent.
        for record in persisted_peers:
            if record["peer_id"] in connected_peer_ids:
                continue
            for address in record["multiaddrs"]:
                if not is_public_dialable_multiaddr(
                    address, expected_peer_id=record["peer_id"],
                ):
                    continue
                try:
                    info = info_from_p2p_addr(Multiaddr(address))
                    host.get_peerstore().add_addrs(info.peer_id, info.addrs, 3600)
                    with trio.fail_after(8):
                        await host.connect(info)
                    persisted_peer_connected += 1
                    break
                except Exception:
                    continue
        # Known non-bootstrap peers are the normal restart path. Public
        # bootstrap nodes are contacted only on first contact or when every
        # persisted independent peer is unreachable.
        fallback_addresses = bootstrap_fallback_addresses(
            persistent_independent_peer_connected, _bootstrap_addresses_from_env()
        )
        bootstrap_attempted = bool(fallback_addresses)
        if fallback_addresses:
            for address in fallback_addresses:
                try:
                    info = info_from_p2p_addr(Multiaddr(address))
                    host.get_peerstore().add_addrs(info.peer_id, info.addrs, 3600)
                    with trio.fail_after(10):
                        await host.connect(info)
                    bootstrap_connected += 1
                except Exception:
                    continue

        # py-libp2p 0.8.2 persistent value/provider stores survive process and
        # host restarts; the state volume is owned by this independent peer.
        dht_store_dir = p2p_state / "dht-record-store"
        dht = _build_persistent_dht(
            host, DHTMode.SERVER, dht_store_dir, KadDHT,
            protocol_prefix=IAOGPT_DHT_PROTOCOL_PREFIX,
        )
        dht.register_validator("iao", IAORecordValidator())
        dht.register_validator("iaogpt-release", ReleaseRecordValidator())
        dht.register_validator("iaogpt-mirror", MirrorReceiptValidator())
        # Public libp2p bootstrap nodes speak /ipfs/kad/1.0.0. Keep that
        # discovery overlay separate from IAOGPT's durable application DHT.
        # Candidate peers are only dialled for the signed IAOGPT protocol; only
        # peers that also speak /iaogpt/kad/1.0.0 enter the application routing
        # table. This avoids mixing arbitrary IPFS values with IAOGPT records.
        discovery_dht = _build_public_discovery_dht(host, DHTMode.CLIENT, KadDHT)
        gossip_nursery = None
        async with AsyncExitStack() as service_stack:
            if nat_traversal is not None:
                for nat_service in nat_traversal.services:
                    await service_stack.enter_async_context(
                        background_trio_service(nat_service)
                    )
            await service_stack.enter_async_context(background_trio_service(discovery_dht))
            if gossip_bus is not None:
                await service_stack.enter_async_context(
                    background_trio_service(gossip_bus.pubsub)
                )
                await service_stack.enter_async_context(
                    background_trio_service(gossip_bus.router)
                )
                gossip_subscription = await gossip_bus.subscribe()
                onion_record_subscription = await gossip_bus.subscribe_onion_records()
                signed_record_subscription = await gossip_bus.subscribe_signed_peer_records()
                gossip_nursery = await service_stack.enter_async_context(trio.open_nursery())
                gossip_nursery.start_soon(
                    gossip_bus.consume_forever, gossip_subscription,
                )
                gossip_nursery.start_soon(
                    gossip_bus.consume_onion_records_forever,
                    onion_record_subscription, record_store,
                )
                gossip_nursery.start_soon(
                    gossip_bus.consume_signed_peer_records_forever,
                    signed_record_subscription, record_store,
                )
            if release_bus is not None:
                release_subscription = await release_bus.subscribe()
                gossip_nursery.start_soon(
                    release_bus.consume_forever, release_subscription,
                )
            if mirror_receipt_bus is not None:
                mirror_receipt_subscription = await mirror_receipt_bus.subscribe()
                gossip_nursery.start_soon(
                    mirror_receipt_bus.consume_forever, mirror_receipt_subscription,
                )
            await service_stack.enter_async_context(background_trio_service(dht))
            # Seed each overlay only with peers that actually speak its protocol.
            for peer_id in host.get_peerstore().peer_ids():
                for network_dht in (discovery_dht, dht):
                    try:
                        await network_dht.add_peer(peer_id)
                    except Exception:
                        continue
            startup_republished = 0
            for stored in record_store.pending_republication(force=True, limit=64):
                try:
                    validate_iao_peer_record(stored["key"], stored["value"])
                    await dht.put_value(stored["key"], stored["value"])
                    record_store.mark_published(stored["key"])
                    startup_republished += 1
                except Exception:
                    continue
            onion_tunnel_manager = None
            onion_tunnel_start_error = None
            try:
                onion_tunnel_manager = OnionPeerTunnelManager(
                    os.environ.get("IAO_TOR_SOCKS_HOST", "peer-tor"),
                    int(os.environ.get("IAO_TOR_SOCKS_PORT", "9050")),
                )
            except Exception as tunnel_error:
                onion_tunnel_start_error = (
                    type(tunnel_error).__name__ + ":" + str(tunnel_error)
                )[:160]
            while not STOP:
                cycle_id = secrets.token_hex(16)
                release_distribution = {
                    "enabled": release_bus is not None,
                    "published_to_dht": False,
                    "published_to_gossipsub": False,
                    "status": "NO_LOCAL_RELEASE_MANIFEST",
                    "error": release_bus_error,
                }
                release_manifest_path = p2p_state / "release-announcement.json"
                if release_bus is not None and CONSENT and release_manifest_path.is_file() and not release_manifest_path.is_symlink():
                    try:
                        release_config = json.loads(release_manifest_path.read_text(encoding="utf-8"))
                        announcement = create_announcement(
                            app_key,
                            version=release_config["version"],
                            commit=release_config["commit"],
                            sha256=release_config["sha256"],
                            package_url=release_config["package_url"],
                            manifest_url=release_config["manifest_url"],
                            onion_url=release_config.get("onion_url"),
                        )
                        release_payload = canonical_release_announcement(announcement)
                        await dht.put_value(
                            "/iaogpt-release/" + announcement["sha256"],
                            release_payload,
                        )
                        release_distribution["published_to_dht"] = True
                        await release_bus.publish(announcement)
                        release_distribution["published_to_gossipsub"] = True
                        release_distribution["status"] = "SIGNED_ANNOUNCEMENT_PUBLISHED"
                        release_distribution["sha256"] = announcement["sha256"]
                        release_distribution["publisher_id"] = announcement["publisher_id"]
                        release_distribution["onion_url_present"] = bool(announcement.get("onion_url"))
                    except Exception as release_publish_error:
                        release_distribution["status"] = "PUBLISH_FAILED"
                        release_distribution["error"] = f"{type(release_publish_error).__name__}:{release_publish_error}"[:160]
                mirror_receipt_distribution = {
                    "enabled": mirror_receipt_bus is not None,
                    "published_to_dht_this_cycle": 0,
                    "published_to_gossipsub_this_cycle": 0,
                    "rejected_outbox_receipts_this_cycle": 0,
                    "status": "GOSSIPSUB_UNAVAILABLE" if mirror_receipt_bus is None else "NO_VERIFIED_ONION_RECEIPTS",
                    "error": mirror_receipt_bus_error,
                }
                if mirror_receipt_bus is not None:
                    try:
                        receipt_result = await mirror_receipt_bus.publish_outbox(
                            dht,
                            state_root / "federation" / "releases" / "mirror-receipts" / "outbox",
                        )
                        mirror_receipt_distribution.update({
                            "published_to_dht_this_cycle": receipt_result["published"],
                            "published_to_gossipsub_this_cycle": receipt_result["published"],
                            "rejected_outbox_receipts_this_cycle": receipt_result["rejected"],
                            "status": "SIGNED_MIRROR_RECEIPTS_PUBLISHED" if receipt_result["published"] else "NO_NEW_RECEIPTS",
                        })
                    except Exception as mirror_publish_error:
                        mirror_receipt_distribution["status"] = "PUBLISH_FAILED"
                        mirror_receipt_distribution["error"] = f"{type(mirror_publish_error).__name__}:{mirror_publish_error}"[:160]
                # Recompute budgets every cycle so peer growth follows the
                # resources available to this independently operated node.
                peer_budget = peer_capacity()
                handshake_budget = handshake_capacity()
                growth_discovery_plan = growth_controller.plan(peer_budget)
                discovery_scan_budget = growth_discovery_plan["candidate_scan_limit"]
                # Open-world discovery: refresh Kademlia with random lookups
                # across populated keyspace buckets. This discovers ordinary,
                # independent libp2p peers; no IAOGPT namespace or provider tag
                # is required. Bootstrap peers are only replaceable first-contact
                # routes, not membership authorities.
                open_dht_discovery_result = {
                    "enabled": True,
                    "method": "Kademlia refresh_routing_table random-key lookups",
                    "scope": "OPEN_LIBP2P_NETWORK",
                    "requires_iao_peer_tag": False,
                    "routing_peers_seen": 0,
                    "candidates_added": 0,
                    "status": "PENDING",
                    "error": None,
                }
                try:
                    with trio.fail_after(30):
                        await discovery_dht.refresh_routing_table()
                    open_dht_discovery_result["status"] = "REFRESHED"
                except Exception as dht_refresh_error:
                    open_dht_discovery_result["status"] = "REFRESH_FAILED"
                    open_dht_discovery_result["error"] = (
                        type(dht_refresh_error).__name__ + ":" + str(dht_refresh_error)[:120]
                    )
                # Every discovered PeerID is treated as an untrusted independent
                # candidate, regardless of application name or protocol family.
                # Only a later signed IAOGPT admission handshake can admit it.
                discovered = {}
                routing_peer_map = {}
                for bucket in discovery_dht.routing_table.buckets:
                    for peer_id in bucket.peer_ids():
                        routing_peer_map[str(peer_id)] = peer_id
                routing_peer_ids = sorted(routing_peer_map)
                discovery_scan_result = growth_controller.select_peer_ids(
                    routing_peer_ids, discovery_scan_budget,
                )
                for peer_key in discovery_scan_result["peer_ids"]:
                    peer_id = routing_peer_map[peer_key]
                    record = _peer_record(
                        peer_id, host.get_peerstore().addrs(peer_id),
                    )
                    if record:
                        # Retain all syntactically valid peer-bound multiaddrs.
                        # The dialer selects available transports; the signed
                        # IAOGPT handshake, not address type, is the trust boundary.
                        record["multiaddrs"] = [
                            address for address in record["multiaddrs"]
                            if is_public_dialable_multiaddr(
                                address, expected_peer_id=record["peer_id"],
                            )
                        ]
                        if record["multiaddrs"]:
                            record["source"] = "open_libp2p_kademlia_routing"
                            record["status"] = "DISCOVERED_UNVERIFIED"
                            record["granted_capabilities"] = []
                            discovered[record["peer_id"]] = (peer_id, record)
                            open_dht_discovery_result["candidates_added"] += 1
                # Onion directories are a bounded, Tor-routed discovery channel.
                # Their self-signed peer records are verified before becoming
                # candidates; they never grant federation admission.
                try:
                    onion_feed_result = await trio.to_thread.run_sync(
                        lambda: fetch_onion_peer_feed(
                            Path(os.environ.get(
                                "IAO_NETWORK_DISCOVERY_CONFIG",
                                str(ROOT / "config" / "network-discovery.json"),
                            )),
                            socks_host=os.environ.get("IAO_TOR_SOCKS_HOST", "peer-tor"),
                            socks_port=int(os.environ.get("IAO_TOR_SOCKS_PORT", "9050")),
                        )
                    )
                except Exception as onion_error:
                    onion_feed_result = {
                        "enabled": True,
                        "status": "ONION_DISCOVERY_CYCLE_FAILED",
                        "feeds_configured": 0,
                        "feeds_fetched": 0,
                        "records_seen": 0,
                        "records_verified": 0,
                        "records_rejected": 0,
                        "candidates": [],
                        "errors": [type(onion_error).__name__ + ":" + str(onion_error)[:120]],
                    }
                # Peer-signed onion records received through GossipSub are
                # persisted locally and become dial candidates on the next cycle.
                try:
                    for stored_onion in record_store.pending_republication(
                        force=True, limit=64,
                    ):
                        try:
                            signed_record = validate_iao_peer_record(
                                stored_onion["key"], stored_onion["value"],
                            )
                        except Exception:
                            continue
                        hostname = signed_record.get("onion_hostname")
                        peer_text = signed_record.get("libp2p_peer_id")
                        addresses = signed_record.get("listen_addresses", [])
                        if not isinstance(hostname, str) or not isinstance(peer_text, str):
                            continue
                        onion_addresses = [
                            address for address in addresses
                            if isinstance(address, str)
                            and address.startswith("/onion3/")
                            and address.endswith("/p2p/" + peer_text)
                        ]
                        if onion_addresses and not any(
                            item.get("peer_id") == peer_text
                            for item in onion_feed_result.get("candidates", [])
                        ):
                            onion_feed_result.setdefault("candidates", []).append({
                                "peer_id": peer_text,
                                "multiaddrs": onion_addresses[:4],
                                "source": "signed-onion-gossip-or-local-dht",
                                "signed_record_key": stored_onion["key"],
                            })
                            onion_feed_result["records_verified"] = (
                                int(onion_feed_result.get("records_verified", 0)) + 1
                            )
                except Exception:
                    pass
                native_endpoint_candidates = []
                native_endpoint_discovery_error = None
                try:
                    active_record_count = record_store.status()["active_records"]
                    signed_peer_records = []
                    for record_offset in range(0, active_record_count, 256):
                        signed_peer_records.extend(record_store.pending_republication(
                            force=True, limit=256, offset=record_offset,
                        ))
                    native_endpoint_candidates = extract_native_endpoint_candidates(
                        signed_peer_records,
                    )
                except Exception as native_discovery_error:
                    native_endpoint_discovery_error = (
                        f"{type(native_discovery_error).__name__}:{native_discovery_error}"
                    )[:160]
                onion_feed_result["native_endpoint_discovery"] = {
                    "signed_records_scanned": active_record_count if native_endpoint_discovery_error is None else 0,
                    "candidates_with_native_endpoints": len(native_endpoint_candidates),
                    "status": (
                        "SIGNED_RECORDS_SCANNED"
                        if native_endpoint_discovery_error is None
                        else "SIGNED_RECORD_SCAN_FAILED"
                    ),
                    "error": native_endpoint_discovery_error,
                    "membership_granted_by_discovery": False,
                }
                onion_dial_candidates = 0
                onion_tunnel_multiaddrs: set[str] = set()
                onion_tunnel_by_peer: dict[str, str] = {}
                onion_tunnel_errors = []
                for candidate in onion_feed_result.get("candidates", []):
                    peer_text = candidate.get("peer_id")
                    for address in candidate.get("multiaddrs", []):
                        if not is_public_dialable_multiaddr(address, expected_peer_id=peer_text):
                            continue
                        try:
                            if onion_tunnel_manager is None:
                                raise RuntimeError("ONION_TUNNEL_MANAGER_UNAVAILABLE")
                            address_parts = address.split("/")
                            onion_host_port = address_parts[2]
                            onion_host, separator, remote_port_text = onion_host_port.partition(":")
                            if not separator or not remote_port_text.isdigit():
                                raise ValueError("ONION_PEER_ADDRESS_PORT_INVALID")
                            local_port = onion_tunnel_manager.add(
                                peer_text, onion_host + ".onion", int(remote_port_text),
                            )
                            local_address = (
                                f"/ip4/127.0.0.1/tcp/{local_port}/p2p/{peer_text}"
                            )
                            info = info_from_p2p_addr(Multiaddr(local_address))
                            if str(info.peer_id) != peer_text:
                                raise ValueError("ONION_TUNNEL_PEER_ID_MISMATCH")
                            discovered[peer_text] = (info.peer_id, {
                                "peer_id": peer_text,
                                "multiaddrs": [address],
                                "source": "tor_onion_signed_directory",
                            })
                            onion_tunnel_multiaddrs.add(local_address)
                            onion_tunnel_by_peer[peer_text] = local_address
                            onion_dial_candidates += 1
                            break
                        except Exception as tunnel_error:
                            if len(onion_tunnel_errors) < 16:
                                onion_tunnel_errors.append(
                                    type(tunnel_error).__name__ + ":" + str(tunnel_error)[:120]
                                )
                            continue
                open_dht_discovery_result["routing_peers_seen"] = len(routing_peer_map)
                onion_feed_result["open_world_dht_discovery"] = open_dht_discovery_result
                onion_feed_result["dial_candidates"] = onion_dial_candidates
                onion_feed_result["tunnel_errors"] = onion_tunnel_errors
                if onion_tunnel_start_error:
                    onion_feed_result["tunnel_start_error"] = onion_tunnel_start_error
                discovery_records = [item[1] for item in discovered.values()]
                persist_discovered_peers(discovery_records, state_dir=p2p_state)
                dial_records = [
                    {
                        **record,
                        "multiaddrs": [onion_tunnel_by_peer[record["peer_id"]]],
                    } if record.get("peer_id") in onion_tunnel_by_peer else record
                    for record in discovery_records
                ]
                # Keep transport connectivity active for a rotating, resource-
                # bounded slice of public peers on every cycle, even when this
                # node has not enabled federation admission. A successful dial
                # is never treated as identity verification or membership.
                transport_connection_cycle = await connect_discovered_peers(
                    host,
                    dial_records,
                    info_from_p2p_addr=info_from_p2p_addr,
                    multiaddr_factory=Multiaddr,
                    address_validator=lambda address, expected_peer_id=None: (
                        address in onion_tunnel_multiaddrs
                        and address.endswith("/p2p/" + str(expected_peer_id))
                    ) or is_public_dialable_multiaddr(
                        address, expected_peer_id=expected_peer_id,
                    ),
                    limit=handshake_budget,
                    cursor=discovery_connect_cursor,
                    timeout=8,
                    local_peer_id=str(host.get_id()),
                )
                discovery_connect_cursor = transport_connection_cycle["next_cursor"]
                if nat_traversal is not None:
                    try:
                        live_connections = host.get_network().connections
                        nat_servers = (
                            list(live_connections.keys())
                            if isinstance(live_connections, dict) else []
                        )
                        await nat_traversal.check_reachability(nat_servers)
                    except Exception as nat_check_error:
                        nat_traversal.last_check_error = (
                            f"{type(nat_check_error).__name__}:{nat_check_error}"
                        )[:160]
                # Discovery observations enter a durable local inbox. BASIC
                # membership is attempted automatically; the remote peer must still
                # sign its own acceptance. Local CONSENT is reserved for extra scopes.
                admission_refresh_records = build_admission_refresh_batch(
                    discovery_records, persisted_independent_peers,
                )
                evidence_inbox.observe(admission_refresh_records)
                # The scheduled GitHub discovery feed is a candidate hint only.
                # It is merged into this peer's durable local inbox; the existing
                # bilateral Ed25519 handshake below remains the only admission gate.
                public_candidate_feed_result = {
                    "status": "DISABLED_NO_FEED_URL", "observed": 0,
                }
                public_candidate_feed_url = os.environ.get(
                    "IAO_FEDERATION_EVIDENCE_FEED_URL", "",
                ).strip()
                if public_candidate_feed_url:
                    try:
                        with trio.fail_after(10):
                            public_candidate_feed_result = await trio.to_thread.run_sync(
                                lambda: import_public_feed(
                                    evidence_inbox,
                                    state_root / "federation" / "evidence-feed-cursor.sha256",
                                    url=public_candidate_feed_url,
                                )
                            )
                    except Exception as feed_error:
                        # A missing or stale auxiliary feed must never stop native DHT
                        # discovery, admission retries, messaging, or replication.
                        public_candidate_feed_result = {
                            "status": "IMPORT_FAILED",
                            "observed": 0,
                            "reason": f"{type(feed_error).__name__}:{feed_error}"[:160],
                        }
                gossip_published_this_cycle = 0
                gossip_publish_error = None
                if gossip_bus is not None and (CONSENT or BASIC_AUTO_ADMIT) and discovery_records:
                    try:
                        gossip_published_this_cycle = await gossip_bus.publish_candidates(
                            discovery_records[:16],
                        )
                    except Exception as gossip_error:
                        gossip_publish_error = (
                            f"{type(gossip_error).__name__}:{gossip_error}"
                        )[:160]
                # Kept for report compatibility; onion discovery is reported separately.
                feed_result = {
                    "status": "ONION_DISCOVERY_RECORDED",
                    "observed": onion_feed_result.get("records_verified", 0),
                }
                _prune_expired_verifications(verified)
                expired_sovereign_leases = sovereign_ledger.expire_leases()
                admitted_at_cycle_start = sovereign_ledger.admitted_peer_ids()
                new_members_admitted_this_cycle = 0
                existing_members_refreshed_this_cycle = 0
                new_member_peer_ids_this_cycle = []
                sovereign_admissions_completed = 0
                bilateral_admission_failures_this_cycle = 0
                admission_attempted_this_cycle = 0
                remote_capabilities_accepted_this_cycle: dict[str, int] = {}
                local_capabilities_accepted_by_remote_this_cycle: dict[str, int] = {}
                cycle_verified = 0
                cycle_failed = 0
                outbound_attestations_sent = 0
                sovereign_messages_sent = 0
                sovereign_admission_failures = 0
                pre_admission_compatibility_attempted = 0
                pre_admission_compatibility_verified = 0
                pre_admission_compatibility_failed = 0
                pre_admission_compatibility_results = []
                interoperability_cycle = {
                    "status": "DISABLED_LOCAL_CONSENT_REQUIRED",
                    "attempted": 0, "verified": 0, "failed": 0, "results": [],
                }
                remote_tasks_sent = 0
                remote_task_failures = 0
                admission_autoprogramming_plan = build_admission_autoprogramming_plan(
                    evidence_inbox.status(),
                    local_consent=(CONSENT or BASIC_AUTO_ADMIT),
                    handshake_capacity=handshake_budget,
                )
                claimed_evidence = (
                    evidence_inbox.claim(limit=admission_autoprogramming_plan["batch_limit"])
                    if admission_autoprogramming_plan["batch_limit"] > 0 else []
                )
                for evidence in claimed_evidence:
                    peer_text = evidence["peer_id"]
                    current_peer = discovered.get(peer_text)
                    if current_peer is None:
                        # A signed observation received from another verified
                        # peer is usable as a dial candidate after local
                        # multiaddr/PeerID validation; it is still unverified.
                        for address in evidence.get("multiaddrs", []):
                            if not is_public_dialable_multiaddr(
                                address, expected_peer_id=peer_text,
                            ):
                                continue
                            try:
                                info = info_from_p2p_addr(Multiaddr(address))
                                if str(info.peer_id) != peer_text:
                                    continue
                                record = {
                                    "peer_id": peer_text,
                                    "multiaddrs": [address],
                                    "source": evidence.get("source", "federation_gossip"),
                                }
                                current_peer = (info.peer_id, record)
                                discovered[peer_text] = current_peer
                                break
                            except Exception:
                                continue
                    if current_peer is None:
                        evidence_inbox.complete(
                            peer_text, verified=False,
                            reason="NO_VALID_DIALABLE_GOSSIP_ADDRESS",
                        )
                        continue
                    peer_id, record = current_peer
                    if STOP:
                        break
                    if peer_text == str(host.get_id()):
                        continue
                    compatibility_preflight = {
                        "status": "SKIPPED_OPTIONAL_PREFLIGHT",
                        "agreed": {},
                    }
                    if CONSENT and PRE_ADMISSION_PREFLIGHT:
                        pre_admission_compatibility_attempted += 1
                        try:
                            with trio.fail_after(15):
                                compatibility_preflight = await negotiate_interoperability(
                                    host, peer_id, app_key, INTEROP_REGISTRY,
                                    consent=CONSENT,
                                )
                            if compatibility_preflight.get("status") != (
                                "SIGNED_INTEROPERABILITY_NEGOTIATION_VERIFIED"
                            ):
                                raise ValueError("PRE_ADMISSION_COMPATIBILITY_UNVERIFIED")
                            pre_admission_compatibility_verified += 1
                        except Exception as compatibility_error:
                            pre_admission_compatibility_failed += 1
                            compatibility_preflight = {
                                "status": "OPTIONAL_PREFLIGHT_FAILED_DIRECT_PROTOCOL_FALLBACK",
                                "reason": (
                                    str(compatibility_error) or type(compatibility_error).__name__
                                )[:160],
                                "agreed": {},
                            }
                        pre_admission_compatibility_results.append({
                            "peer_id": peer_text,
                            "status": compatibility_preflight["status"],
                            "agreed": compatibility_preflight.get("agreed", {}),
                            "reason": compatibility_preflight.get("reason"),
                        })
                    admission_attempted_this_cycle += 1
                    try:
                        # The bilateral admission handshake below already binds
                        # the live libp2p transport identity to the Ed25519 application
                        # identity and verifies both signed consent offers. Avoid a
                        # second mandatory pre-handshake: basic peers need only the
                        # shared federation.message scope; optional capabilities are
                        # negotiated independently and may be added in later cycles.
                        with trio.fail_after(20):
                            admission = await establish_bilateral_admission(
                                host, peer_id, app_key, sovereign_ledger,
                                capabilities, consent=CONSENT,
                                basic_auto_admit=BASIC_AUTO_ADMIT,
                            )
                        if admission.get("status") != "ADMITTED_SCOPED":
                            raise ValueError("SOVEREIGN_BILATERAL_ADMISSION_INCOMPLETE")
                        # The successful bilateral stream is authenticated and
                        # negotiated. Persist its observed JSON wire profile and
                        # exact libp2p protocol; discovery alone never reaches here.
                        try:
                            remote_public_key = bytes.fromhex(admission["public_key"])
                            peer_bridge_runtime.record_authenticated_wire_profile(
                                peer_text,
                                remote_public_key,
                                b"",
                                negotiated_protocols=[SOVEREIGN_PROTOCOL_ID],
                            )
                        except Exception:
                            # Profiling is auxiliary and must never interrupt
                            # admission, messaging, replication, or later cycles.
                            pass
                        # Promote only peers that additionally advertise and
                        # answer the shared IAOGPT DHT protocol. Android clients
                        # may remain DHT clients while still using this peer's
                        # DHT service for lookup; they are never forced into
                        # server mode or made publicly routable.
                        try:
                            iaogpt_dht_member = bool(await dht.add_peer(peer_id))
                        except Exception:
                            iaogpt_dht_member = False
                        verified[peer_text] = {
                            **record,
                            "status": "PROTOCOL_VERIFIED",
                            "iaogpt_dht_member": iaogpt_dht_member,
                            "application_node_id": admission["node_id"],
                            "application_public_key": admission["public_key"],
                            "capabilities": admission["peer_capabilities"],
                            "negotiated_capabilities": admission["negotiated_capabilities"],
                            "consent": True,
                            "sovereign_admission": admission,
                            "pre_admission_compatibility": compatibility_preflight,
                            "membership_status": "ADMITTED_SCOPED",
                            "membership_tier": admission.get("membership_tier", "BASIC"),
                            "federation_member": True,
                            "node_role": "IAOGPT_FEDERATION_PEER",
                            "mesh_topology": "SYMMETRIC_MESH",
                            "mesh_authority": "NONE",
                            "mesh_operational_roles": symmetric_mesh_contract()["operational_roles"],
                            "mesh_role_assignment": "PER_OPERATION_NO_PERMANENT_PRIMARY_OR_SECONDARY",
                            "remote_capabilities_accepted": admission.get("remote_capabilities_accepted", []),
                            "local_capabilities_accepted_by_remote": admission.get("local_capabilities_accepted_by_remote", []),
                            "capabilities_granted_to_peer": admission.get("local_capabilities_accepted_by_remote", []),
                            "remote_storage_quota_accepted": admission.get("remote_storage_quota_accepted", 0),
                            "lease_expires_at": time.time() + admission["lease_seconds"],
                            "last_verified": _now(),
                            "enrollment_performed": True,
                            "reasoning_verified": False,
                        }
                        try:
                            persistent_peer_registry.remember_verified(
                                peer_id=peer_text,
                                multiaddrs=record.get("multiaddrs", []),
                                application_node_id=admission["node_id"],
                                application_public_key=admission["public_key"],
                                capabilities=admission.get("negotiated_capabilities", []),
                                lease_expires_at=verified[peer_text]["lease_expires_at"],
                            )
                            persisted_independent_peers = [
                                item for item in persisted_independent_peers
                                if item.get("peer_id") != peer_text
                            ]
                            persisted_independent_peers.append({
                                "peer_id": peer_text,
                                "multiaddrs": list(record.get("multiaddrs", [])),
                                "application_node_id": admission["node_id"],
                                "application_public_key": admission["public_key"],
                                "capabilities": list(admission.get("negotiated_capabilities", [])),
                                "lease_expires_at": verified[peer_text]["lease_expires_at"],
                            })
                        except Exception as registry_error:
                            persistent_peer_registry_error = (
                                f"{type(registry_error).__name__}:{registry_error}"[:160]
                            )
                            # A bilateral handshake without a durable local
                            # registry commit is authenticated, but NOT a
                            # persistent independent member. Keep it retryable.
                            verified.pop(peer_text, None)
                            evidence_inbox.complete(
                                peer_text, verified=False,
                                reason="LOCAL_PERSISTENT_PEER_REGISTRY_WRITE_FAILED",
                            )
                            failed[peer_text] = {
                                "status": "AUTHENTICATED_NOT_PERSISTENT",
                                "reason": "LOCAL_PERSISTENT_PEER_REGISTRY_WRITE_FAILED",
                                "last_attempt": _now(),
                            }
                            cycle_failed += 1
                            continue
                        sovereign_admissions_completed += 1
                        if peer_text in admitted_at_cycle_start:
                            existing_members_refreshed_this_cycle += 1
                        else:
                            new_members_admitted_this_cycle += 1
                            new_member_peer_ids_this_cycle.append(peer_text)
                            admitted_at_cycle_start.add(peer_text)
                        for capability in admission.get("remote_capabilities_accepted", []):
                            remote_capabilities_accepted_this_cycle[capability] = (
                                remote_capabilities_accepted_this_cycle.get(capability, 0) + 1
                            )
                        for capability in admission.get("local_capabilities_accepted_by_remote", []):
                            local_capabilities_accepted_by_remote_this_cycle[capability] = (
                                local_capabilities_accepted_by_remote_this_cycle.get(capability, 0) + 1
                            )
                        # Record the authenticated bilateral admission as a local
                        # epistemic observation. This does not grant new capabilities.
                        try:
                            digital_brain.perceive(
                                f"Peer {peer_text} completed bilateral signed admission",
                                {
                                    "source_id": peer_text,
                                    "independence_group": admission["public_key"],
                                    "relation": "supports",
                                    "kind": "observation",
                                    "signature_valid": True,
                                    "payload": {
                                        "node_id": admission["node_id"],
                                        "public_key": admission["public_key"],
                                        "negotiated_capabilities": admission["negotiated_capabilities"],
                                        "lease_seconds": admission["lease_seconds"],
                                    },
                                },
                            )
                        except Exception:
                            # Epistemic bookkeeping must never interrupt federation cycles.
                            pass
                        evidence_inbox.complete(
                            peer_text, verified=True, attestation=admission,
                        )
                        failed.pop(peer_text, None)
                        cycle_verified += 1
                    except Exception as exc:
                        bilateral_admission_failures_this_cycle += 1
                        # A failed refresh immediately withdraws the old route;
                        # a stale successful handshake must not mask revocation.
                        verified.pop(peer_text, None)
                        # Keep the durable reconnect hint after a failed refresh.
                        # A timeout or transient network failure is not a signed
                        # revocation; the inbox applies bounded backoff and retries.
                        # Expired leases are excluded on the next process start.
                        evidence_inbox.complete(
                            peer_text, verified=False,
                            reason=f"{type(exc).__name__}:{exc}",
                        )
                        failed[peer_text] = {
                            "status": "UNVERIFIED",
                            "reason": str(exc)[:160] or type(exc).__name__,
                            "last_attempt": _now(),
                        }
                        cycle_failed += 1
                # Publish a local storage offer only when the operator has
                # explicitly assigned a positive byte quota. The signed offer
                # grants storage only: no compute, private-data access, or code
                # execution. Its refresh/retry state is persisted locally.
                resource_offers_sent = 0
                resource_offer_failures = 0
                if (CONSENT and admission_registry is not None
                        and replication_registry is not None
                        and EDGE_STORAGE_OFFER_BYTES > 0):
                    offer_batch, resource_offer_cursor = _rotating_handshake_batch(
                        list(verified.items()), resource_offer_cursor, limit=4,
                    )
                    for peer_text, peer_report in offer_batch:
                        if "edge.resource.offer" not in peer_report.get("negotiated_capabilities", []):
                            continue
                        peer_tuple = discovered.get(peer_text)
                        if peer_tuple is None or peer_text == str(host.get_id()):
                            continue
                        now = int(time.time())
                        try:
                            if not admission_registry.resource_offer_due(
                                peer_text, now=now, refresh_before=3600, retry_after=900,
                            ):
                                continue
                            offer = create_resource_offer(
                                app_key, role="storage",
                                storage_bytes=EDGE_STORAGE_OFFER_BYTES,
                                consent=True,
                                lease_seconds=EDGE_STORAGE_OFFER_LEASE_SECONDS,
                                now=now,
                            )
                            result = await submit_resource_offer(
                                host, peer_tuple[0], app_key, capabilities,
                                offer, consent=CONSENT,
                            )
                            status = result.get("admission", {}).get("status")
                            if status != "ACTIVE_LIMITED":
                                raise ValueError("EDGE_RESOURCE_OFFER_NOT_ADMITTED")
                            admission_registry.record_resource_offer_attempt(
                                peer_text, status="ACTIVE_LIMITED",
                                expires_at=offer["expires_at"], now=now,
                            )
                            resource_offers_sent += 1
                        except Exception:
                            try:
                                admission_registry.record_resource_offer_attempt(
                                    peer_text, status="RETRYABLE_FAILURE",
                                    expires_at=0, now=now,
                                )
                            except Exception:
                                # Local offer-state bookkeeping must not stop
                                # discovery, admission, messaging or recovery.
                                pass
                            resource_offer_failures += 1

                # Exercise PR #247 on the active libp2p transport. Only peers
                # that passed the existing signed identity handshake are
                # contacted; each side must still sign its own scoped offer.
                # Failed/unsupported peers remain unadmitted and do not stop
                # the discovery or federation cycle.
                if CONSENT or BASIC_AUTO_ADMIT:
                    message_batch, message_cursor = _rotating_handshake_batch(
                        list(verified.items()), message_cursor, limit=4,
                    )
                    for peer_text, peer_report in message_batch:
                        peer_tuple = discovered.get(peer_text)
                        if peer_tuple is None or peer_text == str(host.get_id()):
                            continue
                        try:
                            result = await send_signed_application_message(
                                host, peer_tuple[0], app_key, sovereign_ledger,
                                capabilities, sequence=int(time.time() * 1000),
                                capability="federation.message",
                                payload={
                                    "kind": "federation.cycle.heartbeat",
                                    "protocol": "IAOGPT_SOVEREIGN_PEER_CYCLE_V1",
                                    "issued_at": int(time.time()),
                                },
                                consent=CONSENT,
                                basic_auto_admit=BASIC_AUTO_ADMIT,
                            )
                            if result.get("status") == "SIGNED_RECEIPT_VERIFIED":
                                sovereign_messages_sent += 1
                        except Exception:
                            sovereign_admission_failures += 1

                # Exercise signed protocol/format negotiation on the same live
                # peer mesh. Each attempt is bounded and isolated; a peer that
                # lacks this optional protocol cannot interrupt the next cycle.
                if CONSENT or BASIC_AUTO_ADMIT:
                    interop_batch, interop_cursor = _rotating_handshake_batch(
                        list(verified.items()), interop_cursor, limit=4,
                    )
                    interop_candidates = [
                        peer_tuple[0]
                        for peer_text, _peer_report in interop_batch
                        if peer_text != str(host.get_id())
                        and (peer_tuple := discovered.get(peer_text)) is not None
                    ]
                    async def negotiate_interop_candidate(candidate):
                        peer_text = str(candidate)
                        outcome = await communicate_with_peer(
                            {
                                "peer_id": peer_text,
                                "endpoints": [{
                                    "transport": "libp2p",
                                    "address": peer_text,
                                    "peer_handle": candidate,
                                }],
                            },
                            registry=peer_transport_registry,
                            message={"type": "interop.hello"},
                            # BASIC consent permits only the signed, non-sensitive
                            # interoperability hello; privileged scopes remain gated
                            # by CONSENT and their separate bilateral grants.
                            local_consent=bool(CONSENT or BASIC_AUTO_ADMIT),
                            max_attempts=4,
                            timeout_seconds=15,
                        )
                        if outcome.get("status") != "AUTHENTICATED_EXCHANGE_VERIFIED":
                            raise ValueError("NO_AUTHENTICATED_TRANSPORT_EXCHANGE")
                        response = outcome.get("response", {})
                        if response.get("type") != "iaogpt.interop.negotiated":
                            raise ValueError("INTEROP_NEGOTIATION_RESPONSE_INVALID")
                        return {
                            "status": "SIGNED_INTEROPERABILITY_NEGOTIATION_VERIFIED",
                            "agreed": response.get("agreed", {}),
                        }

                    interoperability_cycle = await run_interoperability_negotiation_cycle(
                        interop_candidates,
                        negotiate=negotiate_interop_candidate,
                        consent=bool(CONSENT or BASIC_AUTO_ADMIT),
                        limit=4,
                    )

                native_endpoint_exchange_results = []
                native_endpoint_exchange_attempted = 0
                native_endpoint_exchange_verified = 0
                native_endpoint_exchange_failed = 0
                iroh_basic_admissions_completed = 0
                iroh_application_messages_sent = 0
                iroh_application_message_failures = 0
                if CONSENT or BASIC_AUTO_ADMIT:
                    native_batch, native_endpoint_cursor = _rotating_handshake_batch(
                        [
                            (candidate["peer_id"], candidate)
                            for candidate in native_endpoint_candidates
                            if (
                                candidate.get("node_id") != _node_identity(app_key)[0]
                                and candidate.get("libp2p_peer_id") != str(host.get_id())
                            )
                        ],
                        native_endpoint_cursor,
                        limit=4,
                    )
                    for peer_text, candidate in native_batch:
                        native_endpoint_exchange_attempted += 1
                        try:
                            outcome = await communicate_with_peer(
                                {
                                    "peer_id": peer_text,
                                    "endpoints": candidate["endpoints"],
                                },
                                registry=peer_transport_registry,
                                message={"type": "interop.hello"},
                                local_consent=bool(CONSENT or BASIC_AUTO_ADMIT),
                                max_attempts=32,
                                timeout_seconds=15,
                                attempt_all_transports=True,
                            )
                            response = outcome.get("response", {})
                            if (
                                outcome.get("status") != "AUTHENTICATED_EXCHANGE_VERIFIED"
                                or not isinstance(response, dict)
                                or response.get("type") != "iaogpt.interop.negotiated"
                            ):
                                raise ValueError("NATIVE_ENDPOINT_EXCHANGE_NOT_VERIFIED")
                            native_endpoint_exchange_verified += 1
                            transport_results = outcome.get("results", [])
                            native_endpoint_exchange_results.append({
                                "peer_id": peer_text,
                                "libp2p_peer_id": candidate.get("libp2p_peer_id"),
                                "status": "SIGNED_NATIVE_INTEROP_VERIFIED",
                                "transport": outcome.get("transport"),
                                "successful_transports": outcome.get("successful_transports", []),
                                "transport_results": transport_results,
                                "member": False,
                            })
                            iroh_endpoint = next(
                                (item for item in candidate.get("endpoints", [])
                                 if isinstance(item, dict) and item.get("transport") == "iroh"),
                                None,
                            )
                            if iroh_endpoint is not None and (CONSENT or BASIC_AUTO_ADMIT):
                                try:
                                    from omega.iroh_peer_transport import send_iroh_signed_application_message

                                    iroh_registrations = peer_transport_registry.adapters_for(iroh_endpoint)
                                    iroh_adapter = next(
                                        (item.adapter for item in iroh_registrations
                                         if item.transport_id == "iroh"),
                                        None,
                                    )
                                    if iroh_adapter is None:
                                        raise ValueError("IROH_TRANSPORT_ADAPTER_NOT_REGISTERED")
                                    iroh_message = await send_iroh_signed_application_message(
                                        iroh_adapter,
                                        {"peer_id": peer_text, "endpoints": [iroh_endpoint]},
                                        ledger=sovereign_ledger,
                                        sequence=int(time.time() * 1000),
                                        capability="federation.message",
                                        payload={
                                            "kind": "federation.cycle.heartbeat",
                                            "protocol": "IAOGPT_SOVEREIGN_PEER_CYCLE_V1",
                                            "issued_at": int(time.time()),
                                        },
                                        consent=CONSENT,
                                        basic_auto_admit=BASIC_AUTO_ADMIT,
                                        capabilities=[],
                                    )
                                    native_endpoint_exchange_results[-1]["application_message"] = iroh_message
                                    if iroh_message.get("status") == "SIGNED_RECEIPT_VERIFIED":
                                        native_endpoint_exchange_results[-1]["member"] = True
                                        native_endpoint_exchange_results[-1]["membership_tier"] = iroh_message.get("membership_tier")
                                        native_endpoint_exchange_results[-1]["admission_status"] = iroh_message.get("admission_status")
                                        iroh_basic_admissions_completed += 1
                                        iroh_application_messages_sent += 1
                                        sovereign_messages_sent += 1
                                    else:
                                        iroh_application_message_failures += 1
                                except Exception as iroh_message_error:
                                    iroh_application_message_failures += 1
                                    native_endpoint_exchange_results[-1]["application_message"] = {
                                        "status": "FAILED",
                                        "reason": (
                                            f"{type(iroh_message_error).__name__}:{iroh_message_error}"
                                        )[:160],
                                    }
                            # Keep the best accreditation and successful
                            # transport receipts across cycles; a transient
                            # failure on another adapter cannot downgrade it.
                            try:
                                from omega.federation_autojoin import _persist_transport_accreditation
                                _persist_transport_accreditation(
                                    state_root / "federation", peer_text, {
                                        "peer_id": peer_text,
                                        "discovery_status": "DISCOVERED",
                                        "transport_status": "AUTHENTICATED_EXCHANGE_VERIFIED",
                                        "authenticated": True,
                                        "member": False,
                                        "accreditation": outcome.get("accreditation", {
                                            "schema": "IAOGPT_PEER_ACCREDITATION_V1",
                                            "level": "TRANSPORT_AUTHENTICATED",
                                            "member": False,
                                        }),
                                        "transport_results": transport_results,
                                    },
                                )
                            except Exception:
                                # Evidence persistence is isolated from the live
                                # discovery and negotiation loop.
                                pass
                        except Exception as native_exchange_error:
                            native_endpoint_exchange_failed += 1
                            native_endpoint_exchange_results.append({
                                "peer_id": peer_text,
                                "libp2p_peer_id": candidate.get("libp2p_peer_id"),
                                "status": "FAILED",
                                "reason": (
                                    f"{type(native_exchange_error).__name__}:{native_exchange_error}"
                                )[:160],
                                "member": False,
                            })
                    try:
                        record_store.set_cursor("native_endpoint_exchange", native_endpoint_cursor)
                    except Exception:
                        pass
                else:
                    native_endpoint_exchange_results = []
                native_endpoint_interop_cycle = {
                    "attempted": native_endpoint_exchange_attempted,
                    "verified": native_endpoint_exchange_verified,
                    "failed": native_endpoint_exchange_failed,
                    "iroh_bilateral_basic_admissions_completed": iroh_basic_admissions_completed,
                    "iroh_signed_application_messages_sent": iroh_application_messages_sent,
                    "iroh_signed_application_message_failures": iroh_application_message_failures,
                    "candidates_available": len(native_endpoint_candidates),
                    "results": native_endpoint_exchange_results,
                    "membership_granted_by_exchange": False,
                }

                # Execute only the fixed, read-only status capability on peers
                # that explicitly advertised it in their signed admission offer.
                # This path is off unless both local consent and the separate
                # remote-task opt-in are enabled on this node.
                if CONSENT and REMOTE_TASK_EXECUTION_OPT_IN:
                    task_batch, task_cursor = _rotating_handshake_batch(
                        list(verified.items()), task_cursor, limit=4,
                    )
                    for peer_text, peer_report in task_batch:
                        if REMOTE_TASK_STATUS_CAPABILITY not in peer_report.get("negotiated_capabilities", []):
                            continue
                        peer_tuple = discovered.get(peer_text)
                        if peer_tuple is None or peer_text == str(host.get_id()):
                            continue
                        task_id = f"status-{int(time.time())}-{secrets.token_hex(8)}"
                        try:
                            task_result = await send_remote_task(
                                host, peer_tuple[0], app_key, sovereign_ledger,
                                capabilities, task_id=task_id,
                                capability=REMOTE_TASK_STATUS_CAPABILITY,
                                payload={"request": "status"}, consent=CONSENT,
                            )
                            if task_result.get("status") == "REMOTE_TASK_RECEIPT_VERIFIED":
                                record_verified_remote_task_receipt(
                                    state_root / "federation" / "remote-task-receipts.sqlite3",
                                    task_result,
                                )
                                remote_tasks_sent += 1
                        except Exception:
                            remote_task_failures += 1

                # Drain the durable E2E outbox over the same live libp2p host.
                # Only current bilateral replication grants are eligible; a failed
                # peer leaves its event pending for bounded retry or lease expiry.
                replication_transport_cycle = {
                    "enabled": False, "status": "DISABLED_LOCAL_CONSENT_REQUIRED",
                    "leased": 0, "delivered": 0, "retry_scheduled": 0,
                    "rejected": 0, "peers_attempted": 0,
                }
                replication_heartbeats_enqueued = 0
                replication_heartbeat_failures = 0
                memory_queue_cycle = {"enabled": False, "events_queued": 0,
                                      "peers_attempted": 0, "status": "DISABLED"}
                if CONSENT:
                    eligible_replication_peers = {
                        peer_text: discovered[peer_text][0]
                        for peer_text, peer_report in verified.items()
                        if peer_text in discovered
                        and REPLICATION_CAPABILITY in peer_report.get("negotiated_capabilities", [])
                    }
                    replication_batch, replication_cursor = _rotating_handshake_batch(
                        list(eligible_replication_peers.items()), replication_cursor, limit=2,
                    )
                    cycle_replication_peers = dict(replication_batch)
                    # Federated brain-event metadata is shared only when both
                    # local operators explicitly enable the memory-sync capability.
                    if MEMORY_SYNC_OPT_IN:
                        try:
                            memory_queue_cycle = await queue_memory_events(
                                state_root / "federation" / "digital-brain.sqlite3",
                                host=host, local_peer_id=str(host.get_id()),
                                local_node_id=sovereign_identity(app_key)[0],
                                signing_key=app_key, journal=replication_journal,
                                peer_ledger=sovereign_ledger,
                                peers=cycle_replication_peers, consent=CONSENT,
                                enabled=MEMORY_SYNC_OPT_IN,
                            )
                        except Exception as memory_error:
                            memory_queue_cycle = {
                                "enabled": True, "events_queued": 0,
                                "peers_attempted": 0, "status": "MEMORY_QUEUE_FAILED",
                                "reason": type(memory_error).__name__,
                            }
                    # Emit at most one encrypted heartbeat when that peer has
                    # no pending work. This exercises the real queue/transport
                    # path without growing an offline peer's backlog each cycle.
                    for peer_text, peer_id in replication_batch:
                        if replication_journal.pending_count(peer_text):
                            continue
                        try:
                            admission = sovereign_ledger.require_admitted(
                                peer_text, REPLICATION_CAPABILITY,
                            )
                            recipient_key = await fetch_peer_encryption_key(
                                host, peer_id, sovereign_ledger, consent=CONSENT,
                            )
                            queued = enqueue_encrypted_event(
                                replication_journal, transport_peer_id=peer_text,
                                sender_node_id=sovereign_identity(app_key)[0],
                                recipient_node_id=admission["node_id"],
                                recipient_encryption_public_key=recipient_key,
                                sender_signing_key=app_key,
                                payload={
                                    "kind": "federation.replication.heartbeat",
                                    "protocol": "IAOGPT_E2E_REPLICATION_V1",
                                    "issued_at": int(time.time()),
                                },
                            )
                            replication_heartbeats_enqueued += int(queued.get("inserted", False))
                        except Exception:
                            replication_heartbeat_failures += 1
                    try:
                        with trio.fail_after(75):
                            replication_transport_cycle = await run_replication_transport_cycle(
                                host, local_node_id=sovereign_identity(app_key)[0],
                                signing_key=app_key, journal=replication_journal,
                                peer_ledger=sovereign_ledger,
                                peers=cycle_replication_peers, consent=CONSENT,
                                max_peers=2, max_events_per_peer=1,
                            )
                    except Exception as transport_error:
                        replication_transport_cycle["status"] = "TRANSPORT_CYCLE_FAILED"
                        replication_transport_cycle["last_error"] = (
                            f"{type(transport_error).__name__}:{transport_error}"[:160]
                        )
                replication_transport_status = replication_journal.status()
                memory_consume_cycle = {"received": 0, "rejected": 0, "ignored": 0}
                if MEMORY_SYNC_OPT_IN:
                    try:
                        memory_consume_cycle = consume_memory_events(
                            replication_journal.path,
                            state_root / "federation" / "digital-brain.sqlite3",
                            peer_ledger=sovereign_ledger,
                            local_peer_id=str(host.get_id()),
                            limit=32,
                        )
                    except Exception as memory_error:
                        memory_consume_cycle = {
                            "received": 0, "rejected": 0, "ignored": 0,
                            "error": type(memory_error).__name__,
                        }
                memory_status = memory_sync_status(
                    state_root / "federation" / "digital-brain.sqlite3",
                )
                # Exchange bounded DHT observations over authenticated libp2p.
                # Receivers store them as unverified; local consent and signed
                # handshake remain mandatory before federation membership.
                evidence_gossip_sent = 0
                evidence_gossip_accepted = 0
                if CONSENT and discovery_records:
                    gossip_batch = discovery_records[:16]
                    gossip_peer_batch, gossip_cursor = _rotating_handshake_batch(
                        list(verified.items()), gossip_cursor, limit=4,
                    )
                    for peer_text, peer_report in gossip_peer_batch:
                        if (DISCOVERY_EVIDENCE_CAPABILITY not in peer_report.get("negotiated_capabilities", [])
                                or peer_text == str(host.get_id())):
                            continue
                        peer_tuple = discovered.get(peer_text)
                        if peer_tuple is None:
                            continue
                        try:
                            result = await publish_discovery_evidence(
                                host, peer_tuple[0], app_key, capabilities,
                                gossip_batch, consent=CONSENT,
                            )
                            evidence_gossip_sent += 1
                            evidence_gossip_accepted += int(result.get("accepted", 0))
                        except Exception:
                            continue

                # Gossip locally qualified, locally signed attestations to
                # independently verified peers that negotiated this capability.
                for attestation_path in sorted(attestation_outbox.glob("*.json"))[:4]:
                    if attestation_path.is_symlink() or not attestation_path.is_file():
                        continue
                    if attestation_path.stat().st_size > 96_000:
                        continue
                    try:
                        attestation = json.loads(attestation_path.read_text(encoding="utf-8"))
                        local_node_id = sovereign_identity(app_key)[0]
                        if attestation.get("node_id") != local_node_id:
                            continue
                    except Exception:
                        continue
                    for peer_text, (peer_id, _record) in list(discovered.items())[:8]:
                        peer_report = verified.get(peer_text, {})
                        if (PROMOTION_CAPABILITY not in peer_report.get("negotiated_capabilities", [])
                                or peer_text == str(host.get_id())):
                            continue
                        receipt_path = sent_attestations / (
                            attestation_path.stem + "-" + peer_text + ".json"
                        )
                        if receipt_path.exists() or receipt_path.is_symlink():
                            continue
                        try:
                            receipt = await publish_promotion_attestation(
                                host, peer_id, app_key, capabilities, attestation,
                                consent=CONSENT,
                            )
                            receipt_path.write_text(
                                json.dumps(receipt["receipt"], sort_keys=True), encoding="utf-8"
                            )
                            os.chmod(receipt_path, 0o600)
                            outbound_attestations_sent += 1
                        except Exception:
                            continue
                # Distribute promoted immutable releases only to peers whose
                # locally issued, signed installation grant was imported here.
                outbound_installations = 0
                verified_activation_receipts = 0
                remote_grants_dir = state_root / "federation" / "remote-install-grants"
                sent_installations = state_root / "federation" / "promotions" / "install-sent"
                verified_installations = state_root / "federation" / "promotions" / "install-verified"
                for directory in (sent_installations, verified_installations):
                    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
                if CONSENT and PEER_INSTALL_OPT_IN and remote_grants_dir.is_dir():
                    for grant_path in sorted(remote_grants_dir.glob("*.json"))[:8]:
                        if grant_path.is_symlink() or not grant_path.is_file():
                            continue
                        try:
                            grant = json.loads(grant_path.read_text(encoding="utf-8"))
                            remote_node = grant.get("issuer_node_id")
                            target = next((
                                (peer_text, pair[0]) for peer_text, pair in discovered.items()
                                if verified.get(peer_text, {}).get("application_node_id") == remote_node
                            ), None)
                            if target is None:
                                continue
                            peer_text, peer_id = target
                            for release_meta in sorted(attestation_outbox.parent.joinpath("outbox").glob("*.json"))[:8]:
                                digest = release_meta.stem
                                release_path = state_root / "releases" / digest
                                if release_path.is_symlink() or not release_path.is_dir():
                                    continue
                                sent_path = sent_installations / (digest + "-" + remote_node + ".json")
                                if not sent_path.exists():
                                    with trio.fail_after(30):
                                        sent = await publish_release_bundle(
                                            host, peer_id, app_key, capabilities,
                                            release_path, grant, consent=CONSENT,
                                        )
                                    sent_path.write_text(json.dumps(sent["signed_receipt"], sort_keys=True), encoding="utf-8")
                                    os.chmod(sent_path, 0o600)
                                    outbound_installations += 1
                                verified_path = verified_installations / (digest + "-" + remote_node + ".json")
                                if verified_path.exists():
                                    continue
                                try:
                                    with trio.fail_after(20):
                                        status_result = await request_release_status(
                                            host, peer_id, app_key, capabilities,
                                            grant, consent=CONSENT,
                                        )
                                    remote_status = status_result["status"]
                                    if (remote_status.get("release_digest") == digest
                                            and remote_status.get("status") == "RUNNING"):
                                        verified_path.write_text(
                                            json.dumps(status_result["signed_status"], sort_keys=True), encoding="utf-8",
                                        )
                                        os.chmod(verified_path, 0o600)
                                        verified_activation_receipts += 1
                                except Exception:
                                    continue
                        except Exception:
                            continue
                replication_completed = 0
                replication_degraded = 0
                replication_pending = 0
                if replication_registry is not None:
                    replication_peers = []
                    if admission_registry is not None:
                        for peer_text, peer_report in verified.items():
                            if (peer_text not in discovered
                                    or "edge.shard.store" not in peer_report.get("negotiated_capabilities", [])):
                                continue
                            try:
                                require_active_storage_peer(
                                    {"public_key": peer_report.get("application_public_key")},
                                    admission_registry,
                                )
                            except (KeyError, TypeError, ValueError):
                                continue
                            replication_peers.append(discovered[peer_text][0])
                    replication_pending = len(replication_registry.pending_jobs(limit=128))
                    for job in replication_registry.pending_jobs(limit=4):
                        required_remote = max(0, job["desired_replicas"] - 1)
                        candidates = replication_peers if required_remote else []
                        if len(candidates) < required_remote:
                            continue

                        async def send_replica(peer, manifest, shard_index, ciphertext):
                            return await store_shard_on_peer(
                                host, peer, app_key, capabilities, manifest,
                                shard_index, ciphertext, consent=CONSENT,
                                admission_registry=admission_registry,
                                sovereign_ledger=sovereign_ledger,
                            )

                        try:
                            result = await run_replication_job(
                                replication_registry, job["manifest_id"], candidates,
                                send_shard=send_replica,
                            )
                            if result["healthy"]:
                                replication_completed += 1
                            else:
                                replication_degraded += 1
                        except Exception:
                            replication_degraded += 1
                # Autonomous recovery runs as a bounded subtask inside each
                # existing native federation cycle. It does not alter the
                # cycle interval, process lifecycle, or GitHub Actions.
                recovery_cycle = {
                    "enabled": False,
                    "status": "DISABLED_LOCAL_CONSENT_OR_STORAGE_REQUIRED",
                    "source_loss_observations": 0,
                    "recovery_attempts": 0,
                    "recovered_shards_persisted": 0,
                    "failures": 0,
                    "blocked": [],
                }
                if CONSENT and replication_registry is not None:
                    try:
                        recovery_cycle = await run_independent_recovery_cycle(
                            host, app_key, sovereign_ledger, replication_registry,
                            recovery_proof_store, verified, discovered,
                            requester_peer_id=str(host.get_id()),
                            consent=CONSENT, max_manifests=4, max_attempts=2,
                        )
                    except Exception as recovery_error:
                        # Recovery is isolated: a failed subtask never terminates
                        # discovery, messaging, replication, or the next cycle.
                        recovery_cycle["status"] = "RECOVERY_SUBTASK_FAILED"
                        recovery_cycle["failures"] = (
                            int(recovery_cycle.get("failures", 0)) + 1
                        )
                        recovery_cycle["last_error"] = (
                            f"{type(recovery_error).__name__}:{recovery_error}"[:160]
                        )
                # PR #264's two-operator proof contract is consumed inside every
                # existing persistent federation cycle. This audit is isolated
                # from discovery, replication, and recovery execution.
                source_loss_proof_gate = {
                    "status": "PROOF_INBOX_VERIFICATION_NOT_RUN",
                    "discovered": 0,
                    "verified": 0,
                    "rejected": 0,
                    "proofs": [],
                }
                try:
                    source_loss_proof_gate = verify_source_loss_proof_inbox(
                        state_root / "federation" / "source-loss-proof-inbox",
                        max_documents=16,
                    )
                except Exception as proof_error:
                    source_loss_proof_gate["status"] = "PROOF_INBOX_VERIFICATION_FAILED"
                    source_loss_proof_gate["error"] = type(proof_error).__name__
                onion_file = Path(os.environ.get(
                    "IAO_TOR_ONION_HOSTNAME_FILE",
                    str(p2p_state / "tor-onion-hostname"),
                ))
                try:
                    onion_hostname = onion_file.read_text(encoding="ascii").strip()
                    if not onion_hostname.endswith(".onion") or len(onion_hostname) != 62:
                        onion_hostname = ""
                except OSError:
                    onion_hostname = ""
                onion_multiaddr = None
                onion_address_error = None
                onion_port = 4001
                if onion_hostname:
                    try:
                        onion_multiaddr = build_onion_peer_multiaddr(
                            onion_hostname, str(host.get_id()), port=4001,
                        )
                        record_listen_addresses = build_peer_record_listen_addresses(
                            [str(address) for address in host.get_addrs()],
                            onion_hostname, str(host.get_id()), onion_port=4001,
                        )
                    except (TypeError, ValueError) as address_error:
                        onion_address_error = type(address_error).__name__ + ":" + str(address_error)[:100]
                        onion_hostname = ""
                        record_listen_addresses = [str(address) for address in host.get_addrs()][:16]
                else:
                    record_listen_addresses = [str(address) for address in host.get_addrs()][:16]
                # host.get_addrs() alone contains no /onion3 address. Reserve
                # one signed-record slot for the Tor endpoint so directories
                # can actually return a peer-bound onion dial candidate.
                # Refresh the node's own signed application record before expiry,
                # then republish locally persisted records on a bounded schedule.
                try:
                    configured_native_endpoints = json.loads(
                        os.environ.get("IAO_NATIVE_PEER_ENDPOINTS_JSON", "[]")
                    )
                    native_endpoints = validate_native_endpoints(configured_native_endpoints)
                    native_endpoint_config_error = None
                except (ValueError, TypeError) as endpoint_error:
                    native_endpoints = []
                    native_endpoint_config_error = (
                        f"{type(endpoint_error).__name__}:{endpoint_error}"
                    )[:160]
                if iroh_listener is not None and iroh_listener.ticket:
                    try:
                        native_endpoints = validate_native_endpoints(
                            native_endpoints + [{
                                "transport": "iroh",
                                "address": iroh_listener.ticket,
                            }]
                        )
                        iroh_listener_status["signed_record_created"] = True
                        iroh_listener_status["discovery_method"] = "SIGNED_DHT_RECORD_AND_GOSSIPSUB"
                    except (ValueError, TypeError) as iroh_record_error:
                        iroh_listener_status["signed_record_created"] = False
                        iroh_listener_status["record_error"] = (
                            f"{type(iroh_record_error).__name__}:{iroh_record_error}"
                        )[:160]
                record_key = "/iao/peer/" + _node_identity(app_key)[0]
                existing_record = record_store.get(record_key)
                refresh_record = True
                if existing_record is not None:
                    try:
                        existing_doc = validate_iao_peer_record(record_key, existing_record)
                        refresh_record = (
                            float(existing_doc["expires_at"]) <= time.time() + 43_200
                            or existing_doc.get("onion_hostname") != (onion_hostname or None)
                            or existing_doc.get("listen_addresses") != record_listen_addresses
                            or existing_doc.get("capabilities") != sorted(set(capabilities))[:32]
                            or existing_doc.get("native_endpoints", []) != native_endpoints
                        )
                    except Exception:
                        refresh_record = True
                if refresh_record:
                    new_key, new_value = create_signed_peer_record(
                        app_key,
                        libp2p_peer_id=str(host.get_id()),
                        listen_addresses=record_listen_addresses,
                        onion_hostname=onion_hostname or None,
                        capabilities=capabilities,
                        native_endpoints=native_endpoints,
                        ttl_seconds=86_400,
                    )
                    record_store.put(new_key, new_value)
                onion_feed_result["native_endpoint_advertisement"] = {
                    "configured": len(native_endpoints),
                    "transports": sorted({item["transport"] for item in native_endpoints}),
                    "signed_into_peer_record": bool(native_endpoints),
                    "configuration_error": native_endpoint_config_error,
                    "identity": "same_ed25519_signature_as_peer_record",
                    "discovery": "DHT_AND_SIGNED_RECORD_GOSSIP",
                }
                onion_feed_result["local_onion_service"] = {
                    "hostname_present": bool(onion_hostname),
                    "signed_record_contains_onion_address": bool(onion_multiaddr),
                    "advertised_multiaddr": onion_multiaddr,
                    "advertisement_error": onion_address_error,
                }
                republished_this_cycle = 0
                iroh_record_key = (
                    record_key if iroh_listener is not None
                    and any(item.get("transport") == "iroh" for item in native_endpoints)
                    else None
                )
                if refresh_record and iroh_record_key is not None:
                    iroh_listener_status["discovery_published"] = False
                for stored in record_store.pending_republication(limit=32):
                    try:
                        validate_iao_peer_record(stored["key"], stored["value"])
                        await dht.put_value(stored["key"], stored["value"])
                        record_store.mark_published(stored["key"])
                        republished_this_cycle += 1
                        if iroh_record_key is not None and stored["key"] == iroh_record_key:
                            iroh_listener_status["discovery_published"] = True
                    except Exception:
                        continue
                signed_onion_records_gossiped = 0
                signed_onion_gossip_error = None
                signed_peer_records_gossiped = 0
                signed_peer_gossip_error = None
                if gossip_bus is not None:
                    try:
                        signed_onion_records_gossiped = await gossip_bus.publish_signed_onion_records(
                            record_store.pending_republication(force=True, limit=16),
                        )
                    except Exception as onion_gossip_error:
                        signed_onion_gossip_error = (
                            type(onion_gossip_error).__name__ + ":" + str(onion_gossip_error)
                        )[:160]
                    try:
                        active_record_count = record_store.status()["active_records"]
                        signed_records = []
                        for record_offset in range(0, active_record_count, 256):
                            signed_records.extend(record_store.pending_republication(
                                force=True, limit=256, offset=record_offset,
                            ))
                        if signed_records:
                            start = signed_record_gossip_cursor % len(signed_records)
                            signed_record_batch = (
                                signed_records[start:start + 16]
                                + signed_records[:max(0, 16 - len(signed_records[start:start + 16]))]
                            )
                            signed_peer_records_gossiped = (
                                await gossip_bus.publish_signed_peer_records(signed_record_batch)
                            )
                            if (
                                iroh_record_key is not None
                                and signed_peer_records_gossiped > 0
                                and any(item.get("key") == iroh_record_key for item in signed_record_batch)
                            ):
                                iroh_listener_status["discovery_published"] = True
                            signed_record_gossip_cursor = (
                                start + max(1, signed_peer_records_gossiped)
                            ) % len(signed_records)
                            record_store.set_cursor(
                                "signed_record_gossip", signed_record_gossip_cursor,
                            )
                    except Exception as peer_gossip_error:
                        signed_peer_gossip_error = (
                            type(peer_gossip_error).__name__ + ":" + str(peer_gossip_error)
                        )[:160]
                onion_feed_result["p2p_signed_record_exchange"] = {
                    "topic": "/iaogpt/federation/signed-peer-records/1.0.0",
                    "published_records_this_cycle": signed_peer_records_gossiped,
                    "received_records_total": (
                        gossip_bus.received_signed_peer_records if gossip_bus is not None else 0
                    ),
                    "rejected_records_total": (
                        gossip_bus.rejected_signed_peer_records if gossip_bus is not None else 0
                    ),
                    "signed_onion_compatibility_topic": "/iaogpt/federation/onion-peer-records/1.0.0",
                    "published_onion_records_this_cycle": signed_onion_records_gossiped,
                    "onion_topic_error": signed_onion_gossip_error,
                    "error": signed_peer_gossip_error,
                    "central_directory_required": False,
                    "membership_granted_by_gossip": False,
                    "native_endpoints_included": True,
                }
                # Strict evidence gate: never equate discovery or CI with federation.
                try:
                    live_connections = getattr(host.get_network(), "connections", {})
                    connected_peer_ids = [
                        str(peer_id) for peer_id, connections in live_connections.items()
                        if connections
                    ] if isinstance(live_connections, dict) else []
                except Exception:
                    connected_peer_ids = []
                cycle_evidence = evaluate_federation_cycle_evidence(
                    ledger_path=state_root / "federation" / "sovereign-peer-ledger.sqlite3",
                    replication_db_path=(
                        replication_registry.db_path if replication_registry is not None else None
                    ),
                    replication_journal_db_path=replication_journal.path,
                    persistent_peer_registry_path=p2p_state / "independent-peers.json",
                    source_loss_proof_inbox_path=(
                        state_root / "federation" / "source-loss-proof-inbox"
                    ),
                    connected_peer_ids=connected_peer_ids,
                    cycle_timestamp=int(time.time()),
                )
                growth_control_result = growth_controller.record_cycle(
                    cycle_id,
                    new_members_admitted=new_members_admitted_this_cycle,
                    peer_capacity=peer_budget,
                )
                report = {
                    "schema": "IAOGPT_LIBP2P_FEDERATION_V1",
                    "growth_control": {
                        **growth_discovery_plan,
                        "candidate_scan": discovery_scan_result,
                        "candidate_records_observed_this_cycle": len(discovery_records),
                        "cycle_result": growth_control_result,
                    },
                    "cycle": {
                        "cycle_id": cycle_id,
                        "success_metric": "TWO_DISTINCT_PERSISTENT_BILATERALLY_ADMITTED_PEER_IDENTITIES",
                        "new_members_admitted": new_members_admitted_this_cycle,
                        "existing_members_refreshed": existing_members_refreshed_this_cycle,
                        "independent_peer_accreditation": {
                            "status": cycle_evidence["gates"]["independent_peer_quorum"]["status"],
                            "accredited_peer_count": cycle_evidence["accredited_independent_peer_count"],
                            "accredited_peer_ids": cycle_evidence["accredited_independent_peer_ids"],
                            "required_minimum": cycle_evidence["minimum_independent_peers_per_cycle"],
                            "distinct_admitted_node_identities": cycle_evidence["gates"]["independent_peer_quorum"]["distinct_admitted_node_identities"],
                            "operator_control_status": cycle_evidence["gates"]["independent_operator_control"]["status"],
                            "verified_operator_control_keys": cycle_evidence["gates"]["independent_operator_control"]["verified_operator_control_keys"],
                            "verified_source_loss_proofs": cycle_evidence["verified_source_loss_proof_count"],
                            "operator_identity_scope": cycle_evidence["operator_control_identity_scope"],
                            "local_operator_control_key_ready": local_operator_control_identity is not None,
                            "local_operator_control_key_error": operator_control_key_error,
                            "local_operator_control_key_id": (
                                local_operator_control_identity["operator_id"]
                                if local_operator_control_identity is not None else None
                            ),
                            "reason": cycle_evidence["gates"]["independent_peer_quorum"]["reason"],
                        },
                        "successful": cycle_evidence["gates"]["independent_peer_quorum"]["status"] == "PASS",
                        "status": (
                            "INDEPENDENT_PEER_QUORUM_ACCREDITED"
                            if cycle_evidence["gates"]["independent_peer_quorum"]["status"] == "PASS"
                            else "INDEPENDENT_PEER_QUORUM_NOT_ACREDITED"
                        ),
                        "new_member_peer_ids": sorted(set(new_member_peer_ids_this_cycle)),
                    },
                    "updated_at": _now(),
                    "protocol": PROTOCOL_ID,
                    "federated_memory_sync": {
                        "enabled": bool(MEMORY_SYNC_OPT_IN),
                        "capability": MEMORY_CAPABILITY,
                        "local_opt_in_required": True,
                        "transport": "/iao/federation/replication/1.0.0",
                        "queue": memory_queue_cycle,
                        "consume": memory_consume_cycle,
                        "queued_this_cycle": memory_queue_cycle.get("events_queued", 0),
                        "received_this_cycle": memory_consume_cycle.get("received", 0),
                        "totals": memory_status,
                        "merge_policy": "REMOTE_EVENTS_STORED_SEPARATELY_NOT_AUTO_MERGED_OR_EXECUTED",
                    },
                    "durable_e2e_replication": {
                        "protocol": "/iao/federation/replication/1.0.0",
                        "capability": REPLICATION_CAPABILITY,
                        "database": str(state_root / "federation" / "replication.sqlite3"),
                        "journal": replication_transport_status,
                        "transport_cycle": replication_transport_cycle,
                        "heartbeats_enqueued_this_cycle": replication_heartbeats_enqueued,
                        "heartbeat_key_exchange_failures_this_cycle": replication_heartbeat_failures,
                        "acknowledgement_policy": "REMOTE_ED25519_SIGNATURE_REQUIRED",
                        "requires_live_bilateral_consent": True,
                    },
                    "interoperability": {
                        "capability_manifest": build_capability_manifest(INTEROP_REGISTRY),
                        "transport_adapters_registered": list(peer_transport_registry.transport_ids),
                        "iroh_listener": iroh_listener_status,
                        "native_transport_drivers_registered": [
                            transport for transport in peer_transport_registry.transport_ids
                            if transport != "libp2p"
                        ],
                        "native_endpoint_discovery_status": (
                            "SIGNED_RECORD_GOSSIP_UNAVAILABLE"
                            if gossip_bus is None
                            else (
                                "SIGNED_RECORD_GOSSIP_AND_OUTBOUND_EXCHANGE_ATTEMPTED"
                                if native_endpoint_exchange_attempted
                                else (
                                    "SIGNED_RECORD_CANDIDATES_WAITING_FOR_LOCAL_CONSENT"
                                    if native_endpoint_candidates and not (CONSENT or BASIC_AUTO_ADMIT)
                                    else "SIGNED_RECORD_GOSSIP_ACTIVE_NO_NATIVE_ENDPOINT_CANDIDATES"
                                )
                            )
                        ),
                        "native_endpoint_interop": native_endpoint_interop_cycle,
                        "network_negotiation_attempted_this_cycle": interoperability_cycle["attempted"],
                        "network_negotiation_verified_this_cycle": interoperability_cycle["verified"],
                        "network_negotiation_failed_this_cycle": interoperability_cycle["failed"],
                        "status": interoperability_cycle["status"],
                        "results": interoperability_cycle["results"],
                    },
                    "sovereign_transport": {
                        "protocol": SOVEREIGN_PROTOCOL_ID,
                        "ledger_database": str(state_root / "federation" / "sovereign-peer-ledger.sqlite3"),
                        "local_consent_enabled": bool(CONSENT),
                        "signed_application_receipts_verified_this_cycle": sovereign_messages_sent,
                        "admission_or_message_failures_this_cycle": sovereign_admission_failures,
                        "bilateral_admissions_completed_this_cycle": sovereign_admissions_completed,
                        "expired_leases_this_cycle": expired_sovereign_leases,
                    },
                    "remote_task_execution": {
                        "enabled": bool(remote_task_executor is not None),
                        "capability": REMOTE_TASK_STATUS_CAPABILITY,
                        "scope": "READ_ONLY_LOCAL_NODE_STATUS",
                        "worker_nonce_database": str(state_root / "federation" / "remote-tasks.sqlite3") if remote_task_executor is not None else None,
                        "verified_receipts_database": str(state_root / "federation" / "remote-task-receipts.sqlite3") if remote_task_executor is not None else None,
                        "verified_remote_tasks_this_cycle": remote_tasks_sent,
                        "task_failures_this_cycle": remote_task_failures,
                        "requires_local_consent_and_explicit_opt_in": True,
                    },
                    "peer_id": str(host.get_id()),
                    "listen_addresses": [str(item) for item in host.get_addrs()],
                    "dht_mode": "SERVER",
                    "tor_onion_service": {
                        "hostname": onion_hostname or None,
                        "present": bool(onion_hostname),
                        "end_to_end_route_verified": False,
                    },
                    "dht_persistence": {
                        "enabled": True,
                        "backend": "py-libp2p-persist_dir",
                        "directory": str(dht_store_dir),
                        "restart_recovery_e2e_verified": False,
                        "app_record_store": record_store.status(),
                        "records_republished_on_start": startup_republished,
                        "records_republished_this_cycle": republished_this_cycle,
                    },
                    "bootstrap_connected": bootstrap_connected,
                    "bootstrap_attempted": bootstrap_attempted,
                    "bootstrap_mode": (
                        "PEER_RECOVERY" if persistent_independent_peer_connected
                        else "FIRST_CONTACT" if bootstrap_connected
                        else "NO_PEER_PATH"
                    ),
                    "persisted_peer_records": len(persisted_peers),
                    "persisted_peer_connections": persisted_peer_connected,
                    "persistent_independent_peer_records": len(persisted_independent_peers),
                    "persistent_independent_peer_connections": persistent_independent_peer_connected,
                    "persistent_independent_peer_registry": {
                        **(
                            persistent_peer_registry.status()
                            if persistent_peer_registry_error is None
                            else {
                                "records": len(persisted_independent_peers),
                                "active_verified": 0,
                                "expired_or_invalid": len(persisted_independent_peers),
                            }
                        ),
                        "last_error": persistent_peer_registry_error,
                    },
                    "dht_protocol": IAOGPT_DHT_PROTOCOL_PREFIX + "/kad/1.0.0",
                    "discovery_dht_protocol": PUBLIC_DISCOVERY_DHT_PROTOCOL_PREFIX + "/kad/1.0.0",
                    "dht_peers_discovered": len(discovered),
                    "federation_gossipsub": {
                        **(
                            gossip_bus.status()
                            if gossip_bus is not None
                            else {
                                "enabled": False,
                                "membership_granted_by_gossip": False,
                                "remote_code_executed": False,
                            }
                        ),
                        "runtime_error": gossip_bus_error,
                        "published_candidates_this_cycle": gossip_published_this_cycle,
                        "publish_error_this_cycle": gossip_publish_error,
                    },
                    "federation_release_distribution": {
                        **({"enabled": True, "received": release_bus.received,
                            "rejected": release_bus.rejected, "published": release_bus.published}
                           if release_bus is not None else {"enabled": False}),
                        **release_distribution,
                        "protocol": "/iaogpt/distribution/peer-package/1.0.0",
                        "dht_namespace": "/iaogpt-release/<sha256>",
                        "remote_installation": False,
                    },
                    "federation_onion_mirror_receipts": {
                        **({
                            "enabled": True,
                            "received": mirror_receipt_bus.received,
                            "rejected": mirror_receipt_bus.rejected,
                            "published": mirror_receipt_bus.published,
                        } if mirror_receipt_bus is not None else {"enabled": False}),
                        **mirror_receipt_distribution,
                        "protocol": "/iaogpt/distribution/onion-mirror/1.0.0",
                        "dht_namespace": "/iaogpt-mirror/<receipt_id>",
                        "receipt_verification": "ED25519_SIGNATURE_AND_TTL; ONION_ENDPOINT_PROBED_BY_MIRROR",
                        "membership_granted": False,
                        "remote_code_executed": False,
                    },
                    "federation_evidence_gossip": {
                        "capability": DISCOVERY_EVIDENCE_CAPABILITY,
                        "peer_streams_completed": evidence_gossip_sent,
                        "observations_accepted_by_peers": evidence_gossip_accepted,
                    },
                    "federation_evidence_feed": feed_result,
                    "public_candidate_feed": public_candidate_feed_result,
                    "onion_peer_discovery": onion_feed_result,
                    "federation_evidence_inbox": {
                        "database": str(state_root / "federation" / "evidence-inbox.sqlite3"),
                        "queue": evidence_inbox.status(),
                        "attempts_claimed_this_cycle": len(claimed_evidence),
                        "local_consent_gate": bool(CONSENT),
                        "basic_auto_admission_enabled": bool(BASIC_AUTO_ADMIT),
                        "basic_membership_scope": "SIGNED_BILATERAL_CONSENT_AND_FEDERATION_MESSAGE_ONLY",
                    },
                    "epistemic_engine": _safe_epistemic_status(epistemic_engine),
                    "sovereign_digital_brain": _safe_brain_status(digital_brain),
                    "protocol_verified_peers": len(verified),
                    "elastic_local_capacity": {
                        "peer_inventory_budget": peer_budget,
                        "handshake_budget_per_cycle": handshake_budget,
                        "source": "LOCAL_RAM_CPU_WITH_OPERATOR_LOWER_OVERRIDE",
                        "global_peer_ceiling": None,
                    },
                    "iaogpt_dht_members": sum(
                        1 for peer in verified.values() if peer.get("iaogpt_dht_member")
                    ),
                    "failed_handshakes_this_cycle": cycle_failed,
                    "outbound_attestations_sent_this_cycle": outbound_attestations_sent,
                    "peer_install_opt_in": bool(install_grant_store is not None),
                    "outbound_release_installations_this_cycle": outbound_installations,
                    "verified_remote_activation_receipts_this_cycle": verified_activation_receipts,
                    "verified_this_cycle": cycle_verified,
                    "peers": list(verified.values())[-peer_budget:],
                    "unverified": failed,
                    "local_consent_enabled": CONSENT,
                    "automatic_enrollment": bool(BASIC_AUTO_ADMIT or CONSENT),
                    "basic_auto_admission_enabled": bool(BASIC_AUTO_ADMIT),
                    "automatic_enrollment_policy": (
                        "BASIC_REQUIRES_REMOTE_SIGNED_CONSENT_AND_FRESH_CHALLENGE;"
                        "OPTIONAL_SCOPES_REQUIRE_SEPARATE_LOCAL_AND_REMOTE_CONSENT"
                    ),
                    "nat_traversal": (
                        {
                            **nat_traversal.report(),
                            "runtime_error": nat_traversal_error,
                        }
                        if nat_traversal is not None
                        else {
                            "enabled": False,
                            "status": "UNAVAILABLE",
                            "runtime_error": nat_traversal_error or "NAT_TRAVERSAL_NOT_INITIALIZED",
                            "membership_granted_by_connectivity": False,
                        }
                    ),
                    "public_peer_connectivity": {
                        "enabled": True,
                        "scope": "BOUNDED_ROTATING_OUTBOUND_TRANSPORT_DIALS",
                        "attempted_this_cycle": transport_connection_cycle["attempted"],
                        "connected_this_cycle": transport_connection_cycle["connected"],
                        "failed_this_cycle": transport_connection_cycle["failed"],
                        "connected_peer_ids": transport_connection_cycle["peer_ids"],
                        "next_discovery_cursor": discovery_connect_cursor,
                        "transport_connection_is_not_federation_admission": True,
                    },
                    "admission_autoprogramming": admission_autoprogramming_plan,
                    "pre_admission_compatibility": {
                        "policy": "SIGNED_PEER_MANIFEST_NEGOTIATION_BEFORE_BILATERAL_ADMISSION",
                        "attempted_this_cycle": pre_admission_compatibility_attempted,
                        "verified_this_cycle": pre_admission_compatibility_verified,
                        "failed_this_cycle": pre_admission_compatibility_failed,
                        "results": pre_admission_compatibility_results,
                        "failure_policy": "OPTIONAL_PREFLIGHT_FAILURE_FALLS_BACK_TO_NATIVE_SIGNED_PROTOCOL",
                        "remote_code_executed": False,
                        "membership_granted": False,
                    },
                    "automatic_bilateral_admission": {
                        "enabled": bool(BASIC_AUTO_ADMIT or CONSENT),
                        "basic_auto_admit_enabled": bool(BASIC_AUTO_ADMIT),
                        "privileged_capabilities_require_separate_local_and_remote_consent": True,
                        "policy": "BASIC_AUTO_ADMIT_WITH_REMOTE_SIGNED_CONSENT_AND_FRESH_CHALLENGE",
                        "success_metric": "NEW_FEDERATION_MEMBERS_ADMITTED",
                        "cycle_id": cycle_id,
                        "admission_attempted_this_cycle": admission_attempted_this_cycle,
                        "new_members_admitted_this_cycle": new_members_admitted_this_cycle,
                        "existing_members_refreshed_this_cycle": existing_members_refreshed_this_cycle,
                        "new_member_peer_ids_this_cycle": sorted(set(new_member_peer_ids_this_cycle)),
                        "cycle_success": new_members_admitted_this_cycle > 0,
                        "queue_items_claimed_this_cycle": len(claimed_evidence),
                        "admissions_completed_this_cycle": sovereign_admissions_completed,
                        "admission_failures_this_cycle": bilateral_admission_failures_this_cycle,
                        "remote_capabilities_accepted_this_cycle": remote_capabilities_accepted_this_cycle,
                        "local_capabilities_accepted_by_remote_this_cycle": local_capabilities_accepted_by_remote_this_cycle,
                        "capabilities_granted_to_peer_this_cycle": local_capabilities_accepted_by_remote_this_cycle,
                        "queue": evidence_inbox.status(),
                        "leases_expired_this_cycle": expired_sovereign_leases,
                    },
                    "edge_admission_enabled": bool(admission_registry is not None),
                    "edge_admission_database": str(state_root / "federation" / "edge-admission.sqlite3") if admission_registry is not None else None,
                    "edge_storage_offer": {
                        "enabled": bool(EDGE_STORAGE_OFFER_BYTES > 0 and admission_registry is not None),
                        "bytes_per_peer": EDGE_STORAGE_OFFER_BYTES,
                        "local_quota_bytes": EDGE_STORAGE_QUOTA_BYTES,
                        "lease_seconds": EDGE_STORAGE_OFFER_LEASE_SECONDS,
                        "offers_sent_this_cycle": resource_offers_sent,
                        "offer_failures_this_cycle": resource_offer_failures,
                        "compute_opt_in": False,
                        "remote_code_execution": False,
                        "private_data_access": False,
                    },
                    "edge_replication_enabled": bool(replication_registry is not None),
                    "edge_replication_database": str(state_root / "federation" / "edge-replicas" / "replicas.sqlite3") if replication_registry is not None else None,
                    "edge_replication_signer_trust_count": len(replication_registry.signer_trust) if replication_registry is not None else 0,
                    "independent_recovery": {
                        "cycle": recovery_cycle,
                        "two_operator_source_loss_proof_gate": source_loss_proof_gate,
                        "protocol": "/iao/sovereign/recovery/1.0.0",
                        "transport_registered": bool(CONSENT and replication_registry is not None),
                        "requires_local_consent": True,
                        "requires_admitted_peer_capability": "edge.shard.fetch",
                        "verified_proofs_persisted": recovery_proof_store.verified_count(),
                        "automatic_source_loss_probe": bool(CONSENT and replication_registry is not None),
                        "automatic_cycle_invocation": bool(recovery_cycle.get("enabled")),
                        "source_loss_observations_this_cycle": recovery_cycle.get("source_loss_observations", 0),
                        "recovery_attempts_this_cycle": recovery_cycle.get("recovery_attempts", 0),
                        "recovered_shards_persisted_this_cycle": recovery_cycle.get("recovered_shards_persisted", 0),
                        "cycle_status": recovery_cycle.get("status"),
                    },
                    "replication_jobs_pending": replication_pending,
                    "replication_jobs_completed_this_cycle": replication_completed,
                    "replication_jobs_degraded_this_cycle": replication_degraded,
                    "cycle_evidence_gate": cycle_evidence,
                    "independent_peer_accreditation": {
                        "status": cycle_evidence["gates"]["independent_peer_quorum"]["status"],
                        "accredited_peer_count": cycle_evidence["accredited_independent_peer_count"],
                        "accredited_peer_ids": cycle_evidence["accredited_independent_peer_ids"],
                        "required_minimum": cycle_evidence["minimum_independent_peers_per_cycle"],
                        "distinct_admitted_node_identities": cycle_evidence["gates"]["independent_peer_quorum"]["distinct_admitted_node_identities"],
                        "reason": cycle_evidence["gates"]["independent_peer_quorum"]["reason"],
                        "cycle_timestamp": cycle_evidence["cycle_timestamp"],
                        "discovery_counts_as_admission": False,
                        "ephemeral_runner_counts_as_persistent_peer": False,
                    },
                    "open_p2p_capability_contract": build_network_capability_contract({
                        "dht_peers_discovered": len(discovered),
                        "protocol_verified_peers": len(verified),
                        "bilateral_admissions_completed_this_cycle": sovereign_admissions_completed,
                        "signed_application_receipts_verified_this_cycle": sovereign_messages_sent,
                        "replication_jobs_completed_this_cycle": replication_completed,
                        "edge_replication_enabled": bool(replication_registry is not None),
                        "local_consent_enabled": bool(CONSENT),
                        "recovered_shards_persisted_this_cycle": recovery_cycle.get("recovered_shards_persisted", 0),
                        "verified_source_loss_proofs": source_loss_proof_gate.get("verified", 0),
                        "interop_manifest": build_capability_manifest(INTEROP_REGISTRY),
                        "interop_negotiations_verified_this_cycle": interoperability_cycle["verified"],
                    }),
                    "local_reasoning_available": local_reasoning_available,
                    "reasoning_exchange_verified": False,
                    "remote_code_execution": False,
                }
                report["federation_mesh_cycle"] = build_federation_mesh_cycle(report)
                report["cycle_attestation_status"] = "SIGNED_LOCAL_NODE_REPORT"
                try:
                    report["cycle_attestation"] = build_cycle_attestation(
                        report, app_key, peer_id=str(host.get_id()),
                    )
                except Exception as attestation_error:
                    report["cycle_attestation_status"] = "FAILED"
                    report["cycle_attestation_error"] = (
                        f"{type(attestation_error).__name__}:{attestation_error}"[:160]
                    )
                _write_report(state_root, report)
                for _ in range(INTERVAL):
                    if STOP:
                        break
                    await trio.sleep(1)
            if onion_tunnel_manager is not None:
                try:
                    onion_tunnel_manager.close()
                except Exception:
                    pass
            if iroh_listener is not None:
                try:
                    await iroh_listener.close()
                except Exception:
                    pass
            if gossip_nursery is not None:
                gossip_nursery.cancel_scope.cancel()


def main() -> int:
    import trio
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        trio.run(_run)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
