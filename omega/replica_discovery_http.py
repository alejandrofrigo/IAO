"""Strict-HTTPS adapters with per-source diagnostics and DNS-pinned TLS connections."""
from __future__ import annotations

import concurrent.futures
import http.client
import ipaddress
import json
import secrets
import socket
import ssl
import time
import urllib.parse
from typing import Any

from omega.replica_discovery import discover_from_sources, verify_audit_attestation, verify_peer_record

MAX_RESPONSE_BYTES = 2 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 8


def _resolve_public_addresses(url: str) -> tuple[urllib.parse.SplitResult, list[str]]:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("HTTPS_URL_REQUIRED")
    if parsed.query or parsed.fragment:
        raise ValueError("QUERY_AND_FRAGMENT_NOT_ALLOWED")
    try:
        answers = socket.getaddrinfo(parsed.hostname, parsed.port or 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError("DNS_RESOLUTION_FAILED") from exc
    addresses = list(dict.fromkeys(item[4][0].split("%", 1)[0] for item in answers))
    if not addresses:
        raise ValueError("DNS_NO_ADDRESSES")
    for address in addresses:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError as exc:
            raise ValueError("DNS_INVALID_ADDRESS") from exc
        if not ip.is_global:
            raise ValueError("NON_PUBLIC_DISCOVERY_ADDRESS_REJECTED")
    return parsed, addresses


def _fetch_from_pinned_ip(parsed: urllib.parse.SplitResult, address: str, *, timeout: float, max_bytes: int) -> Any:
    """Connect to the checked IP while TLS SNI and certificate checks use the URL hostname."""
    host = parsed.hostname
    port = parsed.port or 443
    raw = socket.create_connection((address, port), timeout=timeout)
    try:
        context = ssl.create_default_context()
        with context.wrap_socket(raw, server_hostname=host) as conn:
            path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
            conn.sendall((
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host if port == 443 else host + ':' + str(port)}\r\n"
                "Accept: application/json\r\n"
                "Cache-Control: no-store\r\n"
                "Connection: close\r\n"
                "User-Agent: IAOGPT-Replica-Auditor/1\r\n\r\n"
            ).encode("ascii"))
            response = http.client.HTTPResponse(conn)
            response.begin()
            if 300 <= response.status < 400:
                raise ValueError("HTTPS_REDIRECT_REJECTED")
            if response.status < 200 or response.status >= 300:
                raise ValueError(f"HTTPS_STATUS_{response.status}")
            if response.headers.get_content_type() != "application/json":
                raise ValueError("JSON_CONTENT_TYPE_REQUIRED")
            payload = response.read(max_bytes + 1)
            if len(payload) > max_bytes:
                raise ValueError("DISCOVERY_RESPONSE_TOO_LARGE")
            try:
                return json.loads(payload.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError("INVALID_JSON_RESPONSE") from exc
    finally:
        try:
            raw.close()
        except OSError:
            pass


def fetch_json_https(url: str, *, timeout: float = DEFAULT_TIMEOUT_SECONDS, max_bytes: int = MAX_RESPONSE_BYTES) -> Any:
    """Fetch bounded JSON via a previously validated, pinned public IP and strict TLS."""
    parsed, addresses = _resolve_public_addresses(url)
    last_error: Exception | None = None
    for address in addresses:
        try:
            return _fetch_from_pinned_ip(parsed, address, timeout=timeout, max_bytes=max_bytes)
        except (OSError, ssl.SSLError) as exc:
            last_error = exc
    if last_error is not None:
        raise ValueError("PINNED_HTTPS_CONNECTION_FAILED") from last_error
    raise ValueError("PINNED_HTTPS_CONNECTION_FAILED")


def _source_error_code(exc: Exception) -> str:
    message = str(exc)
    known = {
        "HTTPS_URL_REQUIRED", "QUERY_AND_FRAGMENT_NOT_ALLOWED", "DNS_RESOLUTION_FAILED",
        "DNS_NO_ADDRESSES", "DNS_INVALID_ADDRESS", "NON_PUBLIC_DISCOVERY_ADDRESS_REJECTED",
        "HTTPS_REDIRECT_REJECTED", "JSON_CONTENT_TYPE_REQUIRED", "DISCOVERY_RESPONSE_TOO_LARGE",
        "INVALID_JSON_RESPONSE", "PINNED_HTTPS_CONNECTION_FAILED",
    }
    if message in known or message.startswith("HTTPS_STATUS_"):
        return message
    if isinstance(exc, ssl.SSLError):
        return "TLS_CERTIFICATE_OR_HANDSHAKE_FAILED"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "HTTPS_TIMEOUT"
    if isinstance(exc, OSError):
        return "HTTPS_IO_ERROR"
    return "SOURCE_FETCH_OR_PARSE_FAILED"


def discover_over_https_with_diagnostics(
    source_urls: dict[str, str], *, minimum_sources: int = 1, timeout: float = DEFAULT_TIMEOUT_SECONDS
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Fetch registries independently and retain per-source and per-record rejection counts."""
    if minimum_sources < 1:
        raise ValueError("MINIMUM_SOURCES_MUST_BE_POSITIVE")
    if not isinstance(source_urls, dict) or not source_urls:
        return [], []
    collected: dict[str, list[dict[str, Any]]] = {}
    diagnostics: dict[str, dict[str, Any]] = {}

    def fetch_one(name: str, url: str) -> tuple[str, Any]:
        return name, fetch_json_https(url, timeout=timeout)

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(source_urls))) as pool:
        futures = {pool.submit(fetch_one, name, url): name for name, url in source_urls.items()}
        for future in concurrent.futures.as_completed(futures):
            name = futures[future]
            diag = {
                "sourceName": name, "status": "FETCH_FAILED", "errorCode": None,
                "recordsReceived": 0, "validRecords": 0, "rejectedRecords": 0,
                "rejectedReasons": {},
            }
            try:
                _, payload = future.result()
                if isinstance(payload, list):
                    records = payload
                elif isinstance(payload, dict):
                    records = payload.get("records", [])
                else:
                    raise ValueError("SOURCE_JSON_OBJECT_OR_ARRAY_REQUIRED")
                if not isinstance(records, list):
                    raise ValueError("SOURCE_RECORDS_ARRAY_REQUIRED")
                diag["recordsReceived"] = len(records)
                valid = [record for record in records if verify_peer_record(record)]
                rejected = len(records) - len(valid)
                diag["validRecords"] = len(valid)
                diag["rejectedRecords"] = rejected
                if rejected:
                    diag["rejectedReasons"]["INVALID_SIGNED_PEER_RECORD"] = rejected
                diag["status"] = "FETCHED" if not rejected else "FETCHED_WITH_REJECTIONS"
                collected[name] = valid
            except Exception as exc:
                diag["errorCode"] = _source_error_code(exc)
                diag["status"] = "FETCH_FAILED"
                collected[name] = []
            diagnostics[name] = diag

    peers = discover_from_sources(collected, minimum_sources=minimum_sources)
    return peers, [diagnostics[name] for name in sorted(diagnostics)]


def discover_over_https(source_urls: dict[str, str], *, minimum_sources: int = 1, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> list[dict[str, Any]]:
    """Backward-compatible discovery API; diagnostics are available in recurring reports."""
    peers, _ = discover_over_https_with_diagnostics(source_urls, minimum_sources=minimum_sources, timeout=timeout)
    return peers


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
    peers, source_diagnostics = discover_over_https_with_diagnostics(source_urls, minimum_sources=minimum_sources)
    audits = audit_discovered_peers(peers, cid) if cid else []
    verified = sum(item["available"] for item in audits)
    result = "BLOCKED_HOST_REQUIRED" if not peers else "AUDIT_COMPLETED_WITH_VERIFIED_PEERS" if verified else "AUDIT_COMPLETED_NO_VERIFIED_PEERS"
    contributing_sources = sorted({name for peer in peers for name in peer.get("sources", [])})
    return {
        "protocol": "iaogpt-recurring-replica-audit-v1",
        "startedAt": started,
        "completedAt": int(time.time() * 1000),
        "discoveredPeers": len(peers),
        "auditedPeers": len(audits),
        "verifiedPeers": verified,
        "minimumIndependentSources": minimum_sources,
        "sourceNames": contributing_sources,
        "configuredSourceNames": sorted(source_urls),
        "sources": source_diagnostics,
        "audits": audits,
        "result": result,
        "evidenceBoundary": "Each verified result is a nonce-bound readback and unexpired lease at audit time only; scheduled CI is not a continuous availability guarantee."
    }


def post_json_https(
    url: str, payload: dict[str, Any], *, timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> Any:
    """POST JSON through a validated public IP while preserving TLS SNI/certificate checks."""
    parsed, addresses = _resolve_public_addresses(url)
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    last_error: Exception | None = None
    for address in addresses:
        raw = None
        try:
            raw = socket.create_connection((address, parsed.port or 443), timeout=timeout)
            context = ssl.create_default_context()
            with context.wrap_socket(raw, server_hostname=parsed.hostname) as conn:
                path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
                host = parsed.hostname if (parsed.port or 443) == 443 else f"{parsed.hostname}:{parsed.port}"
                headers = (
                    f"POST {path} HTTP/1.1\\r\\nHost: {host}\\r\\n"
                    "Content-Type: application/json\\r\\nAccept: application/json\\r\\n"
                    f"Content-Length: {len(body)}\\r\\nConnection: close\\r\\n"
                    "User-Agent: IAOGPT-Replica-Gossip/1\\r\\n\\r\\n"
                ).encode("ascii")
                conn.sendall(headers + body)
                response = http.client.HTTPResponse(conn)
                response.begin()
                if 300 <= response.status < 400:
                    raise ValueError("HTTPS_REDIRECT_REJECTED")
                if response.status < 200 or response.status >= 300:
                    raise ValueError(f"HTTPS_STATUS_{response.status}")
                if response.headers.get_content_type() != "application/json":
                    raise ValueError("JSON_CONTENT_TYPE_REQUIRED")
                result = response.read(max_bytes + 1)
                if len(result) > max_bytes:
                    raise ValueError("DISCOVERY_RESPONSE_TOO_LARGE")
                return json.loads(result.decode("utf-8"))
        except (OSError, ssl.SSLError) as exc:
            last_error = exc
        finally:
            if raw is not None:
                try:
                    raw.close()
                except OSError:
                    pass
    if last_error is not None:
        raise ValueError("PINNED_HTTPS_CONNECTION_FAILED") from last_error
    raise ValueError("PINNED_HTTPS_CONNECTION_FAILED")
