"""Bounded, privacy-preserving classification for libp2p dial diagnostics."""
from __future__ import annotations

from typing import Any


def classify_dial_failure(exc: BaseException, *, phase: str) -> dict[str, Any]:
    """Return a stable failure class without exposing raw exception text or endpoints."""
    chain: list[BaseException] = []
    current: BaseException | None = exc
    seen: set[int] = set()
    while current is not None and id(current) not in seen and len(chain) < 6:
        seen.add(id(current))
        chain.append(current)
        current = current.__cause__ or current.__context__
    message = " ".join(str(item).lower() for item in chain)
    names = " ".join(type(item).__name__.lower() for item in chain)
    if any(token in message for token in ("peer_id_mismatch", "peer id mismatch", "unexpected peer")):
        failure = "peer_id_mismatch"
    elif any(token in message for token in ("multiaddr", "invalid address", "invalid protocol")):
        failure = "invalid_multiaddr"
    elif any(token in names or token in message for token in ("dns", "gaierror", "name or service not known", "temporary failure in name resolution")):
        failure = "dns_resolution"
    elif any(token in names or token in message for token in ("timeout", "timed out", "deadline exceeded")):
        failure = "timeout"
    elif any(token in message for token in ("connection refused", "actively refused")):
        failure = "connection_refused"
    elif any(token in message for token in ("network is unreachable", "no route to host", "host is unreachable")):
        failure = "network_unreachable"
    elif any(token in message for token in ("multistream", "protocol negotiation", "no protocol", "protocol not supported", "identify protocol")):
        failure = "protocol_negotiation"
    elif any(token in message for token in ("unsupported transport", "transport not supported", "no transport")):
        failure = "unsupported_transport"
    else:
        failure = "other_dial_failure"
    return {
        "phase": phase,
        "status": "failed",
        "failure_class": failure,
        "exception_type": type(exc).__name__[:80],
    }
