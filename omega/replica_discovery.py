"""Coordinator-free signed peer discovery and replica audit primitives."""
from __future__ import annotations
import base64, hashlib, json, time
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PROTOCOL = "iaogpt-replica-peer-v1"
MAX_RECORD_TTL_MS = 24 * 60 * 60 * 1000

def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

def b64decode(value: str) -> bytes:
    return base64.b64decode(value, validate=True)

def peer_id_for_public_key(public_key: str) -> str:
    return base64.b64encode(hashlib.sha256(public_key.encode("utf-8")).digest()).decode("ascii")

def validate_endpoint(endpoint: str) -> bool:
    try:
        parsed = urlsplit(endpoint)
        return parsed.scheme == "https" and bool(parsed.hostname) and parsed.username is None and parsed.password is None and not parsed.query and not parsed.fragment and parsed.path in ("", "/")
    except ValueError:
        return False

def verify_peer_record(record: Any, *, now_ms: int | None = None) -> bool:
    if not isinstance(record, dict): return False
    body, public_key, signature = record.get("body"), record.get("publicKey"), record.get("signature")
    if not isinstance(body, dict) or not isinstance(public_key, str) or not isinstance(signature, str): return False
    try:
        now = int(time.time() * 1000) if now_ms is None else now_ms
        issued, expires = body["issuedAt"], body["expiresAt"]
        if body.get("protocol") != PROTOCOL or body.get("publicKey") != public_key: return False
        if peer_id_for_public_key(public_key) != body["peerId"] or not validate_endpoint(body["endpoint"]): return False
        if isinstance(issued, bool) or isinstance(expires, bool) or not isinstance(issued, int) or not isinstance(expires, int): return False
        if issued > now + 60_000 or expires <= now or expires <= issued or expires - issued > MAX_RECORD_TTL_MS: return False
        if not isinstance(body.get("capabilities"), list) or not body["capabilities"]: return False
        Ed25519PublicKey.from_public_bytes(b64decode(public_key)).verify(b64decode(signature), canonical(body))
        return True
    except Exception:
        return False

def discover_from_sources(sources: dict[str, Iterable[dict[str, Any]]], *, now_ms: int | None = None, minimum_sources: int = 1) -> list[dict[str, Any]]:
    """Merge independent source results, deduplicate peers, retain provenance."""
    if minimum_sources < 1: raise ValueError("MINIMUM_SOURCES_MUST_BE_POSITIVE")
    peers: dict[str, dict[str, Any]] = {}
    for source_name, records in sources.items():
        if not isinstance(source_name, str) or not source_name.strip(): continue
        for record in records:
            if not verify_peer_record(record, now_ms=now_ms): continue
            peer_id = record["body"]["peerId"]
            item = peers.setdefault(peer_id, {"record": record, "sources": set()})
            if record["body"]["expiresAt"] > item["record"]["body"]["expiresAt"]: item["record"] = record
            item["sources"].add(source_name)
    return [{"record": v["record"], "sourceCount": len(v["sources"]), "sources": sorted(v["sources"])} for v in peers.values() if len(v["sources"]) >= minimum_sources]

def audit_attestation_body(attestation: dict[str, Any]) -> dict[str, Any]:
    return {key: attestation[key] for key in ("protocol", "peerId", "cid", "challenge", "durable", "retentionUntil", "storedAt", "auditedAt")}

def verify_audit_attestation(attestation: Any, *, expected_peer_id: str, expected_cid: str, expected_challenge: str, now_ms: int | None = None) -> bool:
    if not isinstance(attestation, dict): return False
    try:
        public_key = attestation["publicKey"]
        if attestation["protocol"] != PROTOCOL or attestation["peerId"] != expected_peer_id or attestation["cid"] != expected_cid or attestation["challenge"] != expected_challenge or attestation["durable"] is not True: return False
        if peer_id_for_public_key(public_key) != expected_peer_id: return False
        now = int(time.time() * 1000) if now_ms is None else now_ms
        if not isinstance(attestation["retentionUntil"], int) or attestation["retentionUntil"] <= now: return False
        Ed25519PublicKey.from_public_bytes(b64decode(public_key)).verify(b64decode(attestation["signature"]), canonical(audit_attestation_body(attestation)))
        return True
    except Exception:
        return False

def audit_endpoints(peers: Iterable[dict[str, Any]], cid: str, *, fetch_json: Callable[[str], dict[str, Any]], challenge_factory: Callable[[], str], now_ms: int | None = None) -> list[dict[str, Any]]:
    """Audit each discovered HTTPS peer independently; errors are isolated."""
    results = []
    for peer in peers:
        body = peer["record"]["body"]; challenge = challenge_factory(); endpoint = body["endpoint"].rstrip("/")
        try:
            status = fetch_json(endpoint + "/v1/replica/status")
            if status.get("peerId") != body["peerId"]: raise ValueError("DISCOVERY_IDENTITY_MISMATCH")
            attestation = fetch_json(endpoint + "/v1/replica/audit/" + cid + "?challenge=" + challenge)
            if not verify_audit_attestation(attestation, expected_peer_id=body["peerId"], expected_cid=cid, expected_challenge=challenge, now_ms=now_ms): raise ValueError("AUDIT_ATTESTATION_INVALID")
            results.append({"peerId": body["peerId"], "endpoint": endpoint, "available": True, "retentionUntil": attestation["retentionUntil"], "sourceCount": peer.get("sourceCount", 1), "result": "AUDIT_VERIFIED"})
        except Exception as exc:
            results.append({"peerId": body["peerId"], "endpoint": endpoint, "available": False, "sourceCount": peer.get("sourceCount", 1), "result": str(exc) or "AUDIT_FAILED"})
    return results
