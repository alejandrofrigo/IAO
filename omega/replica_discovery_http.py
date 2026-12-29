"""Disabled legacy HTTPS replica discovery and audit adapter.

Replica membership, audit challenges, receipts and source-loss recovery use
native libp2p streams and the IAOGPT application DHT. This module performs no
outbound HTTP calls and cannot provide federation evidence.
"""
from __future__ import annotations

DISABLED_REASON = "CENTRAL_HTTPS_REPLICA_DISCOVERY_DISABLED_P2P_ONLY"


def fetch_json_https(*_args, **_kwargs):
    raise RuntimeError(DISABLED_REASON)


def post_json_https(*_args, **_kwargs):
    raise RuntimeError(DISABLED_REASON)


def discover_over_https_with_diagnostics(*_args, **_kwargs):
    return [], [{"status": "DISABLED_BY_SOVEREIGN_POLICY",
                 "reason": DISABLED_REASON}]


def discover_over_https(*_args, **_kwargs):
    return []


def audit_discovered_peers(*_args, **_kwargs):
    return []


def recurring_audit(*_args, **_kwargs):
    return {"result": "DISABLED_BY_SOVEREIGN_POLICY",
            "legacy_https_adapter": "DISABLED_BY_SOVEREIGN_POLICY",
            "discovered": 0, "audited": 0, "verified": 0,
            "reason": DISABLED_REASON}


def build_report(*_args, **_kwargs):
    return recurring_audit()
