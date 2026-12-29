#!/usr/bin/env python3
"""Refresh the public libp2p relay candidate manifest only from a live reservation proof."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


def build_manifest(
    summary: dict[str, Any],
    report_bytes: bytes,
    run_id: str,
    commit_sha: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    observed = now or datetime.now(timezone.utc)
    if summary.get("result") != "PASS" or summary.get("relayReservationEstablished") is not True:
        raise ValueError("LIVE_CIRCUIT_RELAY_RESERVATION_NOT_PROVEN")
    if summary.get("webrtcRelayAddressAvailable") is not True or summary.get("relayFallbackAvailable") is not True:
        raise ValueError("LIBP2P_WEBRTC_RELAY_FALLBACK_NOT_PROVEN")
    results = summary.get("results")
    if not isinstance(results, list):
        raise ValueError("RELAY_PROBE_RESULTS_MISSING")
    candidates = []
    for item in results:
        if not isinstance(item, dict):
            continue
        peer_id = item.get("peerId")
        multiaddr = item.get("multiaddr")
        local_peer_id = summary.get("localPeerId")
        webrtc_addresses = item.get("webrtcRelayMultiaddrs")
        webrtc_path_proven = (
            item.get("webrtcRelayAddressAvailable") is True
            and isinstance(local_peer_id, str)
            and isinstance(webrtc_addresses, list)
            and any(
                isinstance(address, str)
                and address.endswith("/p2p-circuit/webrtc/p2p/" + local_peer_id)
                and isinstance(peer_id, str)
                and ("/p2p/" + peer_id + "/p2p-circuit/webrtc/p2p/") in address
                for address in webrtc_addresses
            )
        )
        if (
            item.get("status") != "PASS"
            or item.get("relayServiceSupported") is not True
            or item.get("relayReservationEstablished") is not True
            or not webrtc_path_proven
            or item.get("actualPeerId") != peer_id
            or not isinstance(peer_id, str)
            or not isinstance(multiaddr, str)
            or not (("/quic-v1/webtransport/" in multiaddr and ("/certhash/" in multiaddr or multiaddr.startswith("/dns/"))) or ("/tls/ws" in multiaddr and multiaddr.startswith(("/dns4/", "/dns6/"))))
            or not multiaddr.endswith("/p2p/" + peer_id)
        ):
            continue
        candidates.append({
            "peerId": peer_id,
            "multiaddr": multiaddr,
            "transport": "websockets" if "/tls/ws" in multiaddr else "webtransport",
            "verificationStatus": "VERIFIED",
            "relayServiceSupported": True,
            "relayReservationEstablished": True,
            "webrtcRelayAddressAvailable": True,
            "source": item.get("source") or "public-dht-discovery-authenticated-peer",
        })
    if not candidates:
        raise ValueError("NO_VERIFIED_PUBLIC_RELAY_RESERVATION_CANDIDATES")
    observed_at = observed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    expires_at = (observed + timedelta(hours=24)).astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return {
        "schema": "IAOGPT_LIBP2P_BROWSER_BOOTSTRAP_CANDIDATES_V1",
        "source": {
            "workflow": "IAOGPT browser libp2p Circuit Relay v2 bootstrap probe",
            "runId": str(run_id),
            "commit": commit_sha,
            "reportSha256": hashlib.sha256(report_bytes).hexdigest(),
            "observedAt": observed_at,
        },
        "expiresAt": expires_at,
        "discoveryOnly": True,
        "candidateOnly": True,
        "browserVerified": True,
        "enrollmentPerformed": False,
        "applicationMessagesSent": False,
        "candidates": candidates[:8],
        "browserVerification": {
            "result": "PASS",
            "runId": str(run_id),
            "actualPeerId": candidates[0]["peerId"],
            "relayReservationEstablished": True,
            "webrtcRelayAddressAvailable": True,
            "relayFallbackAvailable": True,
            "discoveryOnly": True,
        },
    }


def update_manifest(repo: str, token: str, manifest: dict[str, Any], run_id: str) -> None:
    api = f"https://api.github.com/repos/{repo}/contents/web/libp2p-browser-bootstrap.json"
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "IAOGPT-relay-bootstrap-refresh",
    }
    request = urllib.request.Request(api + "?ref=main", headers=headers)
    with urllib.request.urlopen(request, timeout=30) as response:
        current = json.loads(response.read())
    payload = {
        "message": f"Refresh verified IAOGPT libp2p relay candidates ({run_id})",
        "content": base64.b64encode((json.dumps(manifest, indent=2) + "\n").encode()).decode(),
        "sha": current["sha"],
        "branch": "main",
    }
    body = json.dumps(payload).encode()
    request = urllib.request.Request(api, data=body, headers={**headers, "Content-Type": "application/json"}, method="PUT")
    with urllib.request.urlopen(request, timeout=30) as response:
        result = json.loads(response.read())
    if result.get("commit", {}).get("sha") is None:
        raise RuntimeError("GITHUB_BOOTSTRAP_MANIFEST_UPDATE_NOT_CONFIRMED")


def main() -> None:
    event = os.environ.get("GITHUB_EVENT_NAME", "")
    ref = os.environ.get("GITHUB_REF", "")
    if event not in {"schedule", "push", "workflow_dispatch"} or ref != "refs/heads/main":
        raise SystemExit("BOOTSTRAP_REFRESH_MAIN_ONLY")
    summary_path = Path(os.environ.get("IAO_LIBP2P_PROBE_SUMMARY", "artifacts/browser-libp2p/summary.json"))
    report_bytes = summary_path.read_bytes()
    summary = json.loads(report_bytes)
    manifest = build_manifest(
        summary,
        report_bytes,
        os.environ["GITHUB_RUN_ID"],
        os.environ["GITHUB_SHA"],
    )
    update_manifest(os.environ["GITHUB_REPOSITORY"], os.environ["GH_TOKEN"], manifest, os.environ["GITHUB_RUN_ID"])
    print(json.dumps({
        "result": "REFRESHED",
        "candidateCount": len(manifest["candidates"]),
        "expiresAt": manifest["expiresAt"],
        "reportSha256": manifest["source"]["reportSha256"],
    }))


if __name__ == "__main__":
    main()
