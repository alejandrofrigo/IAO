"""Strict-HTTPS adapters for multi-source replica discovery and recurring audits."""
from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import secrets
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from omega.replica_discovery import discover_from_sources, verify_audit_attestation

MAX_RESPONSE_BYTES = 2 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 8


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "HTTPS_REDIRECT_REJECTED", headers, fp)


def _assert_public_https_url(url: str) -> None:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("HTTPS_URL_REQUIRED")
    if parsed.query or parsed.fragment:
        raise ValueError("QUERY_AND_FRAGMENT_NOT_ALLOWED")
    try:
        addresses = {item[4][0] for item in socket.getaddrinfo(parsed.hostname, parsed.port or 443, type=socket.SOCK_STREAM)}
    except OSError as exc:
        raise ValueError("DNS_RESOLUTION_FAILED") from exc
    if not addresses:
        raise ValueError("DNS_NO_ADDRESSES")
    for address in addresses:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
        if not ip.is_global:
            raise ValueError("NON_PUBLIC_DISCOVERY_ADDRESS_REJECTED")


def fetch_json_https(url: str, *, timeout: float = DEFAULT_TIMEOUT_SECONDS, max_bytes: int = MAX_RESPONSE_BYTES) -> Any:
    """Fetch bounded JSON over certificate-validated HTTPS; never follows redirects."""
    _assert_public_https_url(url)
    request = urllib.request.Request(url, headers={"Accept": "application/json", "Cache-Control": "no-store", "User-Agent": "IAOGPT-Replica-Auditor/1"})
    opener = urllib.request.build_opener(_NoRedirect())
    with opener.open(request, timeout=timeout) as response:
        if response.geturl() != url:
            raise ValueError("UNEXPECTED_FINAL_URL")
        content_type = response.headers.get_content_type()
        if content_type != "application/json":
            raise ValueError("JSON_CONTENT_TYPE_REQUIRED")
        payload = response.read(max_bytes + 1)
    if len(payload) > max_bytes:
        raise ValueError("DISCOVERY_RESPONSE_TOO_LARGE")
    return json.loads(payload.decode("utf-8"))


def discover_over_https(source_urls: dict[str, str], *, minimum_sources: int = 1, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> list[dict[str, Any]]:
    """Read source registries concurrently; one unavailable source cannot mask others."""
    if not isinstance(source_urls, dict) or not source_urls:
        return []
    collected: dict[str, list[dict[str, Any]]] = {}
    workers = min(16, len(source_urls))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(fetch_json_https, url, timeout=timeout): name for name, url in source_urls.items()}
        for future in concurrent.futures.as_completed(futures):
            name = futures[future]
            try:
                payload = future.result()
                records = payload if isinstance(payload, list) else payload.get("records", []) if isinstance(payload, dict) else []
                if not isinstance(records, list):
                    raise ValueError("SOURCE_RECORDS_ARRAY_REQUIRED")
                collected[name] = records
            except Exception:
                collected[name] = []
    return discover_from_sources(collected, minimum_sources=minimum_sources)


def audit_discovered_peers(peers: list[dict[str, Any]], cid: str, *, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> list[dict[str, Any]]:
    """Audit peers concurrently using fresh challenge-bound attestations."""
    if not peers:
        return []

    def audit(peer: dict[str, Any]) -> dict[str, Any]:
        body = peer["record"]["body"]
        endpoint = body["endpoint"].rstrip("/")
        challenge = secrets.token_urlsafe(24)
        try:
            status = fetch_json_https(endpoint + "/v1/replica/status", timeout=timeout)
            if status.get("peerId") != body["peerId"]:
                raise ValueError("DISCOVERY_IDENTITY_MISMATCH")
            audit_url = endpoint + "/v1/replica/audit/" + urllib.parse.quote(cid, safe="") + "?challenge=" + urllib.parse.quote(challenge, safe="")
            attestation = fetch_json_https(audit_url, timeout=timeout)
            if not verify_audit_attestation(attestation, expected_peer_id=body["peerId"], expected_cid=cid, expected_challenge=challenge):
                raise ValueError("AUDIT_ATTESTATION_INVALID")
            return {"peerId": body["peerId"], "endpoint": endpoint, "available": True, "retentionUntil": attestation["retentionUntil"], "sourceCount": peer.get("sourceCount", 1), "result": "AUDIT_VERIFIED"}
        except Exception as exc:
            return {"peerId": body["peerId"], "endpoint": endpoint, "available": False, "sourceCount": peer.get("sourceCount", 1), "result": str(exc) or "AUDIT_FAILED"}

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(peers))) as pool:
        return list(pool.map(audit, peers))


def recurring_audit(source_urls: dict[str, str], cid: str, *, minimum_sources: int = 1) -> dict[str, Any]:
    started = int(time.time() * 1000)
    peers = discover_over_https(source_urls, minimum_sources=minimum_sources)
    audits = audit_discovered_peers(peers, cid) if cid else []
    verified = sum(item["available"] for item in audits)
    result = "BLOCKED_HOST_REQUIRED" if not peers else "AUDIT_COMPLETED_WITH_VERIFIED_PEERS" if verified else "AUDIT_COMPLETED_NO_VERIFIED_PEERS"
    return {
        "protocol": "iaogpt-recurring-replica-audit-v1",
        "startedAt": started,
        "completedAt": int(time.time() * 1000),
        "discoveredPeers": len(peers),
        "auditedPeers": len(audits),
        "verifiedPeers": verified,
        "minimumIndependentSources": minimum_sources,
        "sourceNames": sorted(source_urls),
        "audits": audits,
        "result": result,
        "evidenceBoundary": "Each verified result is a nonce-bound readback and unexpired lease at audit time only; scheduled CI is not a continuous availability guarantee."
    }
