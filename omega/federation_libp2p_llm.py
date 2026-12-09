"""OpenAI-compatible LLM adapter for native libp2p federation peers."""
from __future__ import annotations

import os
import time
from pathlib import Path

MAX_PEERS = 64
CAPABILITY = "llm.reasoning"
OFFER_CAPABILITY = "edge.resource.offer"
TRUTHY = {"1", "true", "yes", "on"}


def _local_compute_limits() -> tuple[int, int] | None:
    """Require a separate, explicit opt-in and operator-defined resource caps."""
    if os.environ.get("IAO_LIBP2P_COMPUTE_CONSENT", "").strip().lower() not in TRUTHY:
        return None
    try:
        cpu = int(os.environ.get("IAO_LIBP2P_COMPUTE_CPU_PERCENT", ""))
        memory = int(os.environ.get("IAO_LIBP2P_COMPUTE_MEMORY_BYTES", ""))
    except (TypeError, ValueError):
        return None
    if not 1 <= cpu <= 100 or not 1 <= memory <= (1 << 40):
        return None
    return cpu, memory


def providers(*, report_path: Path | None = None) -> list[dict]:
    """Expose verified peers and fresh DHT hints; hints remain unverified."""
    if os.environ.get("IAO_LIBP2P_CONSENT", "").strip().lower() not in TRUTHY:
        return []
    if _local_compute_limits() is None:
        return []
    state = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao")).expanduser()
    report_path = report_path or (
        state / "federation" / "libp2p" / "federation-report.json"
    )
    result: list[dict] = []
    seen_peers: set[str] = set()
    report = {}
    if not report_path.is_symlink() and report_path.is_file():
        try:
            if time.time() - report_path.stat().st_mtime <= 900:
                import json
                report = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            report = {}
    if (isinstance(report, dict)
            and report.get("schema") == "IAOGPT_LIBP2P_FEDERATION_V1"
            and report.get("local_consent_enabled") is True
            and isinstance(report.get("peers"), list)):
        from omega.libp2p_federation import is_public_dialable_multiaddr
        for peer in report["peers"][:MAX_PEERS]:
            if (not isinstance(peer, dict)
                    or peer.get("status") != "PROTOCOL_VERIFIED"
                    or peer.get("consent") is not True
                    or not {CAPABILITY, OFFER_CAPABILITY}.issubset(
                        set(peer.get("negotiated_capabilities", []))
                    )
                    or not isinstance(peer.get("peer_id"), str)
                    or not isinstance(peer.get("multiaddrs"), list)
                    or not peer.get("multiaddrs")):
                continue
            peer_id = peer["peer_id"]
            lease = peer.get("lease_expires_at")
            if (peer_id in seen_peers
                    or isinstance(lease, bool)
                    or not isinstance(lease, (int, float))
                    or lease <= time.time()):
                continue
            addrs = [
                item for item in peer["multiaddrs"][:16]
                if isinstance(item, str)
                and is_public_dialable_multiaddr(
                    item, expected_peer_id=peer_id,
                )
            ]
            if not addrs:
                continue
            seen_peers.add(peer_id)
            result.append({
                "id": f"libp2p:{peer_id}:reasoning",
                "peer_id": peer_id,
                "multiaddrs": addrs[:8],
                "model": "IAOGPT-native-reasoning",
                "enabled": True,
                "priority": 40,
                "transport": "federation-libp2p",
                "network_transport": "libp2p",
                "discovery_status": "PROTOCOL_VERIFIED",
                "negotiated_capabilities": sorted({CAPABILITY, OFFER_CAPABILITY}),
            })

    from omega.libp2p_discovery import load_gpt_provider_candidates
    candidate_path = state / "federation" / "libp2p" / "gpt-provider-candidates.json"
    for peer in load_gpt_provider_candidates(candidate_path):
        peer_id = peer["peer_id"]
        if peer_id in seen_peers:
            continue
        seen_peers.add(peer_id)
        # Bind every discovered dial address to the PeerID returned by the
        # DHT. Bare IP/TCP addresses are incomplete libp2p dial targets, and
        # a conflicting /p2p suffix must never be silently rewritten.
        bound_addrs = []
        for raw_addr in peer["multiaddrs"][:16]:
            if not isinstance(raw_addr, str):
                continue
            if "/p2p/" in raw_addr:
                if raw_addr.rsplit("/p2p/", 1)[-1] != peer_id:
                    continue
                bound_addrs.append(raw_addr)
            else:
                bound_addrs.append(raw_addr.rstrip("/") + "/p2p/" + peer_id)
        if not bound_addrs:
            continue
        result.append({
            "id": f"libp2p:{peer_id}:discovered",
            "peer_id": peer_id,
            "multiaddrs": bound_addrs[:8],
            "model": "IAOGPT-native-reasoning",
            "enabled": True,
            "priority": 50,
            "transport": "federation-libp2p",
            "network_transport": "libp2p",
            "discovery_status": "DISCOVERED_UNVERIFIED",
            "negotiated_capabilities": [],
        })
        if len(result) >= MAX_PEERS:
            break
    return result


def request(provider: dict, messages: list[dict], timeout: float):
    """Send one bounded reasoning request over a mutually authenticated stream."""
    if os.environ.get("IAO_LIBP2P_CONSENT", "").strip().lower() not in TRUTHY:
        raise RuntimeError("P2P_LOCAL_CONSENT_REQUIRED")
    compute_limits = _local_compute_limits()
    if compute_limits is None:
        raise RuntimeError("P2P_LOCAL_COMPUTE_OPT_IN_REQUIRED")
    import trio
    from multiaddr import Multiaddr
    from libp2p import new_host
    from libp2p.identity_utils import (
        create_identity_from_seed, load_identity, save_identity,
    )
    from libp2p.tools.utils import info_from_p2p_addr

    from omega.federation_identity import load_or_create_key
    from omega.libp2p_discovery import _load_or_create_identity
    from omega.edge_admission import create_resource_offer
    from omega.libp2p_gpt_client import request_admitted_reasoning

    # Keep the outbound client identity in exactly the same durable state
    # directory used by the persistent GPT daemon. Falling back to
    # libp2p_discovery._state_dir() here split identities when IAO_STATE_DIR
    # was unset (daemon: /var/lib/iao; client: repository/.state).
    state = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao")).expanduser()
    p2p_state = state / "federation" / "libp2p"
    p2p_state.mkdir(parents=True, exist_ok=True)
    key_pair = _load_or_create_identity(
        p2p_state / "peer-identity.key",
        create_identity_from_seed, load_identity, save_identity,
    )
    app_key = load_or_create_key(state / "federation-node-ed25519.key")
    peer_id = provider.get("peer_id")
    if not isinstance(peer_id, str) or not peer_id:
        raise ValueError("P2P_PROVIDER_PEER_ID_INVALID")
    prompt_parts = []
    for item in messages[-12:]:
        if not isinstance(item, dict):
            continue
        role = str(item.get("role", "user"))[:20]
        text = item.get("content", "")
        if isinstance(text, list):
            text = " ".join(
                str(part.get("text", "")) for part in text
                if isinstance(part, dict)
            )
        if isinstance(text, str) and text:
            prompt_parts.append(f"{role}: {text}")
    prompt = "\n\n".join(prompt_parts)[-15000:]
    if not prompt:
        raise ValueError("P2P_PROVIDER_PROMPT_EMPTY")
    cpu_percent, memory_bytes = compute_limits
    offer = create_resource_offer(
        app_key, role="compute", memory_bytes=memory_bytes,
        cpu_percent=cpu_percent, consent=True, compute_opt_in=True,
        lease_seconds=600,
    )
    local_capabilities = [OFFER_CAPABILITY, CAPABILITY]

    budget = min(max(float(timeout), 3.0), 60.0)

    async def exchange():
        host = new_host(key_pair=key_pair)
        async with host.run(listen_addrs=[]):
            last_error = None
            deadline = trio.current_time() + budget
            for raw_addr in provider["multiaddrs"]:
                remaining = deadline - trio.current_time()
                if remaining <= 0:
                    break
                try:
                    address = raw_addr
                    if "/p2p/" in address:
                        suffix = address.rsplit("/p2p/", 1)[-1]
                        if suffix != peer_id:
                            continue
                    else:
                        address = address.rstrip("/") + "/p2p/" + peer_id
                    info = info_from_p2p_addr(Multiaddr(address))
                    if str(info.peer_id) != peer_id:
                        continue
                    with trio.fail_after(remaining):
                        host.get_peerstore().add_addrs(
                            info.peer_id, info.addrs, 300,
                        )
                        await host.connect(info)
                        response = await request_admitted_reasoning(
                            host, info.peer_id, app_key, local_capabilities,
                            offer=offer, prompt=prompt, model=provider["model"],
                            consent=True,
                        )
                    payload = response["reasoning"]["response"]
                    answer = payload.get("result")
                    if not isinstance(answer, str) or not answer.strip():
                        raise ValueError("P2P_REASONING_RESPONSE_EMPTY")
                    return answer.strip(), payload.get("model") or provider["model"]
                except Exception as exc:
                    last_error = exc
            raise RuntimeError(
                "P2P_REASONING_PEER_UNAVAILABLE:"
                + (type(last_error).__name__ if last_error else "NO_VALID_ADDRESS")
            )

    return trio.run(exchange)


def collaborate(messages: list[dict], peers: list[dict], *,
                timeout: float = 25.0, max_peers: int = 3) -> list[dict]:
    """Consult distinct native GPT peers concurrently and return bounded evidence."""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    selected = []
    seen = set()
    for peer in peers:
        peer_id = peer.get("peer_id")
        if not isinstance(peer_id, str) or peer_id in seen:
            continue
        seen.add(peer_id)
        selected.append(peer)
        if len(selected) >= max_peers:
            break
    if len(selected) < 2:
        return []
    results = []
    with ThreadPoolExecutor(
        max_workers=len(selected), thread_name_prefix="iao-libp2p-gpt",
    ) as pool:
        futures = {pool.submit(request, peer, messages, timeout): peer for peer in selected}
        try:
            for future in as_completed(futures, timeout=timeout + 5):
                peer = futures[future]
                try:
                    answer, upstream_model = future.result()
                except Exception:
                    continue
                results.append({
                    "peer_id": peer["peer_id"],
                    "provider_id": peer["id"],
                    "model": peer["model"],
                    "upstream_model": upstream_model,
                    "network_transport": "libp2p",
                    "reply": answer[:20_000],
                })
        except TimeoutError:
            pass
    return results
