"""Outbound GPT requests to independently discovered IAOGPT providers.

A DHT result is only a candidate. This client dials the advertised peer,
checks the transport identity, completes the signed mutual handshake, and
requests only the negotiated reasoning capability. The consuming node does
not offer local compute; the serving node independently enforces its own
operator compute consent before running its local model adapter.
"""
from __future__ import annotations

from typing import Any


def _peer_text(peer: Any) -> str:
    pretty = getattr(peer, "pretty", None)
    return str(pretty() if callable(pretty) else peer)


def _require_peer_attestation(value: Any, expected_peer_id: str) -> None:
    if (not isinstance(value, dict)
            or value.get("verified") is not True
            or value.get("transport") != "libp2p"
            or value.get("libp2p_peer_id") != expected_peer_id):
        raise ValueError("P2P_REMOTE_PEER_ATTESTATION_INVALID")


async def request_admitted_reasoning(
    host: Any,
    peer_id: Any,
    key: Any,
    capabilities: list[str],
    *,
    prompt: str,
    model: str = "",
    consent: bool = False,
) -> dict[str, Any]:
    """Request remote GPT reasoning without offering local compute resources.

    The remote node independently enforces its own explicit provider-side
    compute consent before invoking its local model adapter.
    """
    from omega.libp2p_federation import _peer_text, request_reasoning

    if consent is not True:
        raise ValueError("P2P_LOCAL_CONSENT_REQUIRED")
    if "llm.reasoning" not in capabilities:
        raise ValueError("P2P_LOCAL_REQUIRED_CAPABILITIES_MISSING")

    expected_peer_id = _peer_text(peer_id)
    reasoning = await request_reasoning(
        host, peer_id, key, capabilities, prompt=prompt,
        consent=True, model=model, capability="llm.reasoning",
    )
    _require_peer_attestation(reasoning.get("attestation"), expected_peer_id)
    response = reasoning.get("response")
    if (not isinstance(response, dict)
            or response.get("type") != "reasoning.response"
            or not isinstance(response.get("result"), str)
            or not response["result"].strip()):
        raise ValueError("P2P_REASONING_RESPONSE_INVALID")
    return {
        "status": "GPT_REASONING_EXCHANGED",
        "peer_id": expected_peer_id,
        "states": ["AUTHENTICATED", "GPT_REASONING_EXCHANGED"],
        "reasoning": reasoning,
    }


async def discover_and_request_reasoning(
    dht: Any,
    host: Any,
    key: Any,
    capabilities: list[str],
    *,
    prompt: str,
    network_id: str = "iaogpt-mainnet-v1",
    model: str = "",
    consent: bool = False,
    max_candidates: int = 8,
) -> dict[str, Any]:
    """Discover candidates, dial safely, admit, then exchange one GPT response.

    The caller explicitly opts in to network use; it does not need to donate
    local compute. Failures are retained as bounded diagnostic codes; no peer is
    marked admitted unless the remote signed protocol returns ACTIVE_LIMITED.
    """
    import trio
    from multiaddr import Multiaddr
    from libp2p.tools.utils import info_from_p2p_addr
    from omega.libp2p_discovery import find_gpt_providers
    from omega.libp2p_federation import is_public_dialable_multiaddr

    if consent is not True:
        raise ValueError("P2P_LOCAL_CONSENT_REQUIRED")
    if not isinstance(max_candidates, int) or isinstance(max_candidates, bool) or not 1 <= max_candidates <= 32:
        raise ValueError("P2P_PROVIDER_LIMIT_INVALID")

    candidates = await find_gpt_providers(dht, network_id, limit=max_candidates)
    failures: list[dict[str, str]] = []
    for candidate in candidates:
        expected_peer_id = candidate.get("peer_id")
        if not isinstance(expected_peer_id, str) or not expected_peer_id:
            continue
        for address in candidate.get("multiaddrs", [])[:8]:
            try:
                address_text = str(address)
                if "/p2p/" in address_text:
                    if not address_text.endswith("/p2p/" + expected_peer_id):
                        raise ValueError("P2P_DISCOVERY_PEER_ID_MISMATCH")
                    dial_address = address_text
                else:
                    dial_address = address_text.rstrip("/") + "/p2p/" + expected_peer_id
                if not is_public_dialable_multiaddr(
                    dial_address, expected_peer_id=expected_peer_id,
                ):
                    raise ValueError("P2P_DISCOVERY_ADDRESS_NOT_PUBLIC_DIALABLE")
                peer_info = info_from_p2p_addr(Multiaddr(dial_address))
                if _peer_text(peer_info.peer_id) != expected_peer_id:
                    raise ValueError("P2P_DISCOVERY_PEER_ID_MISMATCH")
                with trio.fail_after(10):
                    await host.connect(peer_info)
                result = await request_admitted_reasoning(
                    host, peer_info.peer_id, key, capabilities,
                    prompt=prompt, model=model, consent=True,
                )
                result["candidate_status"] = candidate.get("status", "DISCOVERED_UNVERIFIED")
                result["states"] = [
                    "DISCOVERED_UNVERIFIED",
                    "AUTHENTICATED",
                    "ADMITTED",
                    "GPT_REASONING_EXCHANGED",
                ]
                return result
            except Exception as exc:
                code = (
                    str(exc) if isinstance(exc, ValueError)
                    and len(str(exc)) <= 96 else "P2P_PROVIDER_ATTEMPT_FAILED"
                )
                failures.append({"peer_id": expected_peer_id, "error": code})
                if len(failures) >= 32:
                    break
            if len(failures) >= 32:
                break

    return {
        "status": "NO_ADMITTED_GPT_PROVIDER",
        "discovered_candidates": len(candidates),
        "failures": failures[:32],
    }
