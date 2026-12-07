#!/usr/bin/env python3
"""Persistent libp2p DHT node with native IAOGPT federation admission."""
from __future__ import annotations

import json
import os
import signal
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from omega.federation_identity import load_or_create_key  # noqa: E402
from omega.libp2p_discovery import (  # noqa: E402
    DEFAULT_BOOTSTRAP,
    _load_or_create_identity,
    _peer_record,
    persist_discovered_peers,
)
from omega.libp2p_federation import (  # noqa: E402
    PROTOCOL_ID,
    is_public_dialable_multiaddr,
    open_verified_stream,
    register_protocol,
)
from omega.libp2p_bootstrap import (  # noqa: E402
    bootstrap_addresses,
    cached_peer_multiaddrs,
)

STOP = False
INTERVAL = max(60, min(int(os.environ.get("IAO_LIBP2P_INTERVAL_SECONDS", "300")), 3600))
PORT = max(1024, min(int(os.environ.get("IAO_LIBP2P_PORT", "4001")), 65535))
MAX_PEERS = 100
MAX_HANDSHAKES_PER_CYCLE = 12
CONSENT = os.environ.get("IAO_LIBP2P_CONSENT", "").strip().lower() in {"1", "true", "yes", "on"}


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


async def _run():
    import trio
    from multiaddr import Multiaddr
    from libp2p import new_host
    from libp2p.identity_utils import (
        create_identity_from_seed, load_identity, save_identity,
    )
    from libp2p.kad_dht.kad_dht import DHTMode, KadDHT
    from libp2p.tools.anyio_service import background_trio_service
    from libp2p.tools.utils import info_from_p2p_addr

    state_root = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao")).expanduser()
    p2p_state = state_root / "federation" / "libp2p"
    p2p_state.mkdir(parents=True, exist_ok=True, mode=0o700)
    identity_path = p2p_state / "peer-identity.key"
    key_pair = _load_or_create_identity(
        identity_path, create_identity_from_seed, load_identity, save_identity,
    )
    app_key = load_or_create_key(state_root / "federation-node-ed25519.key")
    # Advertise reasoning only when a local, configured model provider exists.
    # Federated peers are excluded here to prevent recursive relay loops.
    capabilities = ["federation.identity", "federation.capabilities"]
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
    host = new_host(key_pair=key_pair)
    register_protocol(
        host, app_key, capabilities, consent=CONSENT,
        reasoning_handler=reasoning_handler,
    )

    bootstrap_connected = 0
    cached_connected = 0
    verified = {}
    failed = {}
    listen = Multiaddr(f"/ip4/0.0.0.0/tcp/{PORT}")
    async with host.run(listen_addrs=[listen]):
        seeds = bootstrap_addresses(os.environ.get("IAO_LIBP2P_BOOTSTRAP_ADDRESSES"))
        for address in seeds:
            try:
                info = info_from_p2p_addr(Multiaddr(address))
                host.get_peerstore().add_addrs(info.peer_id, info.addrs, 3600)
                with trio.fail_after(10):
                    await host.connect(info)
                bootstrap_connected += 1
            except Exception:
                continue

        # Reconnect to peers learned in earlier sessions; this removes the
        # default seed list as a recurring dependency after initial bootstrap.
        cached = cached_peer_multiaddrs(p2p_state / "peers.json")
        for peer_text, address in cached:
            try:
                info = info_from_p2p_addr(Multiaddr(address))
                if str(info.peer_id) != peer_text:
                    continue
                host.get_peerstore().add_addrs(info.peer_id, info.addrs, 3600)
                with trio.fail_after(8):
                    await host.connect(info)
                cached_connected += 1
            except Exception:
                continue

        dht = KadDHT(host, DHTMode.SERVER, enable_random_walk=True)
        async with background_trio_service(dht):
            while not STOP:
                try:
                    with trio.fail_after(30):
                        await dht.refresh_routing_table()
                except Exception:
                    pass
                discovered = {}
                for bucket in dht.routing_table.buckets:
                    for peer_id in bucket.peer_ids():
                        if len(discovered) >= MAX_PEERS:
                            break
                        record = _peer_record(peer_id, host.get_peerstore().addrs(peer_id))
                        if record:
                            record["multiaddrs"] = [
                                address for address in record["multiaddrs"]
                                if is_public_dialable_multiaddr(
                                    address, expected_peer_id=record["peer_id"],
                                )
                            ]
                            if record["multiaddrs"]:
                                discovered[record["peer_id"]] = (peer_id, record)
                persist_discovered_peers(
                    [item[1] for item in discovered.values()], state_dir=p2p_state,
                )
                cycle_verified = 0
                cycle_failed = 0
                for peer_text, (peer_id, record) in list(discovered.items())[:MAX_HANDSHAKES_PER_CYCLE]:
                    if STOP:
                        break
                    if peer_text == str(host.get_id()):
                        continue
                    try:
                        with trio.fail_after(15):
                            stream, attestation = await open_verified_stream(
                                host, peer_id, app_key, capabilities, consent=CONSENT,
                            )
                            await stream.close()
                        verified[peer_text] = {
                            **record,
                            "status": "PROTOCOL_VERIFIED",
                            "application_node_id": attestation["node_id"],
                            "application_public_key": attestation["public_key"],
                            "capabilities": attestation["capabilities"],
                            "negotiated_capabilities": attestation["negotiated_capabilities"],
                            "consent": True,
                            "lease_expires_at": time.time() + attestation["lease_seconds"],
                            "last_verified": _now(),
                            "enrollment_performed": False,
                            "reasoning_verified": False,
                        }
                        cycle_verified += 1
                    except Exception as exc:
                        # A failed refresh immediately withdraws the old route;
                        # a stale successful handshake must not mask revocation.
                        verified.pop(peer_text, None)
                        failed[peer_text] = {
                            "status": "UNVERIFIED",
                            "reason": type(exc).__name__,
                            "last_attempt": _now(),
                        }
                        cycle_failed += 1
                report = {
                    "schema": "IAOGPT_LIBP2P_FEDERATION_V1",
                    "updated_at": _now(),
                    "protocol": PROTOCOL_ID,
                    "peer_id": str(host.get_id()),
                    "listen_addresses": [str(item) for item in host.get_addrs()],
                    "dht_mode": "SERVER",
                    "bootstrap_connected": bootstrap_connected,
                    "bootstrap_hints_configured": len(seeds),
                    "cached_peers_reconnected": cached_connected,
                    "dht_peers_discovered": len(discovered),
                    "protocol_verified_peers": len(verified),
                    "failed_handshakes_this_cycle": cycle_failed,
                    "verified_this_cycle": cycle_verified,
                    "peers": list(verified.values())[-MAX_PEERS:],
                    "unverified": failed,
                    "local_consent_enabled": CONSENT,
                    "automatic_enrollment": False,
                    "local_reasoning_available": local_reasoning_available,
                    "reasoning_exchange_verified": False,
                    "remote_code_execution": False,
                }
                _write_report(state_root, report)
                for _ in range(INTERVAL):
                    if STOP:
                        break
                    await trio.sleep(1)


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
