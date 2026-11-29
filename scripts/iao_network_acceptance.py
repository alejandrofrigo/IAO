#!/usr/bin/env python3
"""Live acceptance probe for the deployed IAO Tor/IPFS network.

Run inside the IAO API container. A successful self-check proves the local
Tor onion publication and IPFS API are reachable. Full acceptance additionally
requires live IPFS swarm peers and a separately operated IAO onion peer.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit


def _get_json(url: str, timeout: float = 8.0) -> dict:
    with urllib.request.urlopen(url, timeout=timeout) as response:
        value = json.loads(response.read(1_000_001))
    if not isinstance(value, dict):
        raise RuntimeError("JSON_OBJECT_REQUIRED")
    return value


def _post_json(url: str, timeout: float = 8.0) -> dict:
    request = urllib.request.Request(url, data=b"", method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        value = json.loads(response.read(1_000_001))
    if not isinstance(value, dict):
        raise RuntimeError("JSON_OBJECT_REQUIRED")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", default="http://127.0.0.1:8080")
    parser.add_argument("--ipfs-api", default="http://127.0.0.1:5001")
    parser.add_argument(
        "--config",
        default=os.environ.get(
            "IAO_NETWORK_DISCOVERY_CONFIG",
            "/app/config/network-discovery.production.json",
        ),
    )
    args = parser.parse_args()
    result = {
        "protocol": "iao-network-acceptance",
        "version": 1,
        "checks": {},
        "independent_iao_peers_verified": 0,
        "ipfs_swarm_peers": None,
    }

    try:
        socks_host = os.environ.get("IAO_TOR_SOCKS_HOST", "127.0.0.1")
        socks_port = int(os.environ.get("IAO_TOR_SOCKS_PORT", "9050"))
        with socket.create_connection((socks_host, socks_port), timeout=5):
            pass
        result["checks"]["tor_socks"] = "PASS"
    except Exception as exc:
        result["checks"]["tor_socks"] = type(exc).__name__

    local_identity = None
    try:
        publication = _get_json(
            args.api.rstrip("/") + "/.well-known/iao-federation.json"
        )
        local_identity = _get_json(args.api.rstrip("/") + "/fed/v1/identity")
        from omega.federation import Node
        if (not Node.verify_publication(publication)
                or publication.get("consent") is not True
                or publication.get("node_id") != local_identity.get("node_id")):
            raise RuntimeError("LOCAL_PUBLICATION_INVALID")
        result["checks"]["local_onion_publication"] = "PASS"
    except Exception as exc:
        result["checks"]["local_onion_publication"] = type(exc).__name__

    try:
        _post_json(args.ipfs_api.rstrip("/") + "/api/v0/id")
        peers = _post_json(args.ipfs_api.rstrip("/") + "/api/v0/swarm/peers")
        peer_list = peers.get("Peers", [])
        if not isinstance(peer_list, list):
            raise RuntimeError("IPFS_PEER_LIST_INVALID")
        result["ipfs_swarm_peers"] = len(peer_list)
        result["checks"]["ipfs_api"] = "PASS"
        result["checks"]["ipfs_swarm"] = (
            "PASS" if peer_list else "NO_CONNECTED_SWARM_PEERS"
        )
    except Exception as exc:
        result["checks"]["ipfs_api"] = type(exc).__name__
        result["checks"]["ipfs_swarm"] = "UNAVAILABLE"

    feeds = []
    try:
        config = json.loads(Path(args.config).read_text(encoding="utf-8"))
        feeds = config.get("tor_onion_feeds", [])
        if not isinstance(feeds, list):
            raise RuntimeError("TOR_FEED_LIST_INVALID")
    except Exception as exc:
        result["checks"]["configured_onion_feeds"] = type(exc).__name__
        feeds = []

    remote_verified = 0
    if local_identity is not None:
        try:
            import os as _os
            from omega.federation import Node, verify_identity_challenge
            from omega.federation_transport import (
                fetch_onion_json,
                post_onion_federation_json,
            )
            for feed in feeds[:20]:
                try:
                    publication = fetch_onion_json(feed, timeout=20, max_bytes=500_000)
                    if (not Node.verify_publication(publication)
                            or publication.get("consent") is not True):
                        continue
                    endpoint = publication.get("endpoint")
                    parsed = urlsplit(endpoint if isinstance(endpoint, str) else "")
                    if (parsed.scheme != "http" or not parsed.hostname
                            or not parsed.hostname.endswith(".onion")
                            or parsed.path != "/fed/v1/message"
                            or parsed.query or parsed.fragment):
                        continue
                    origin = "http://" + parsed.hostname
                    if publication.get("node_id") == local_identity.get("node_id"):
                        continue
                    nonce = _os.urandom(32).hex()
                    request_ts = time.time()
                    challenge = {
                        "v": 1,
                        "protocol": "iao-federation",
                        "from": local_identity["node_id"],
                        "to": publication["node_id"],
                        "nonce": nonce,
                        "ts": request_ts,
                    }
                    status, response = post_onion_federation_json(
                        origin + "/fed/v1/handshake",
                        challenge,
                        timeout=20,
                        max_bytes=65_536,
                    )
                    if status != 200 or not isinstance(response, dict):
                        continue
                    remote_identity = {
                        "protocol": "iao-federation",
                        "version": 1,
                        "node_id": publication["node_id"],
                        "public_key": publication["public_key"],
                    }
                    proof = verify_identity_challenge(
                        remote_identity,
                        response,
                        requester_id=local_identity["node_id"],
                        nonce=nonce,
                        request_ts=request_ts,
                        now=time.time(),
                        skew=60.0,
                    )
                    if proof.get("ok") is True:
                        remote_verified += 1
                except Exception:
                    continue
            result["independent_iao_peers_verified"] = remote_verified
            result["checks"]["independent_iao_federation"] = (
                "PASS" if remote_verified else "NOT_DEMONSTRATED_NO_VERIFIED_REMOTE_PEER"
            )
        except Exception as exc:
            result["checks"]["independent_iao_federation"] = type(exc).__name__
    else:
        result["checks"]["independent_iao_federation"] = "BLOCKED_LOCAL_IDENTITY_UNAVAILABLE"

    try:
        status = _get_json(args.api.rstrip("/") + "/fed/v1/status")
        result["checks"]["federation_status_endpoint"] = "PASS"
        result["reported_status"] = {
            "onion_service_published": status.get("onion_service_published") is True,
            "verified_onion_peer_count": status.get("verified_onion_peer_count", 0),
            "peer_trust_confirmed": status.get("peer_trust_confirmed") is True,
        }
    except Exception as exc:
        result["checks"]["federation_status_endpoint"] = type(exc).__name__

    result["overall"] = (
        "INDEPENDENT_P2P_CONFIRMED"
        if result["checks"].get("tor_socks") == "PASS"
        and result["checks"].get("local_onion_publication") == "PASS"
        and result["checks"].get("ipfs_api") == "PASS"
        and result["checks"].get("ipfs_swarm") == "PASS"
        and remote_verified > 0
        else "TRANSPORT_OR_REMOTE_PEER_STILL_UNVERIFIED"
    )
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if result["overall"] == "INDEPENDENT_P2P_CONFIRMED" else 2


if __name__ == "__main__":
    raise SystemExit(main())
