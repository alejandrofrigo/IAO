"""Opt-in Tor v3 discovery for voluntarily published IAOGPT federation peers.

This module queries explicitly configured public onion registries. It does not
scan hidden services, execute remote code, or grant membership. Signed peer
manifests with federation_open=true become handshake-eligible candidates only.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import ssl
import secrets
import threading
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DOMAIN = b"IAOGPT-ONION-PEER-MANIFEST-V1\0"
SCHEMA = "iaogpt-onion-peer-manifest"
VERSION = 1
MAX_REGISTRY_BYTES = 512 * 1024
MAX_MANIFESTS = 256
MAX_MANIFEST_TTL = 7 * 24 * 60 * 60
MAX_CLOCK_SKEW = 300
ONION_RE = re.compile(r"^[a-z2-7]{56}$")


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _base58btc(data: bytes) -> str:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = int.from_bytes(data, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = alphabet[remainder] + encoded
    zeros = len(data) - len(data.lstrip(b"\0"))
    return "1" * zeros + (encoded or ("" if zeros else "1"))


def libp2p_ed25519_peer_id(public_key: bytes) -> str:
    if len(public_key) != 32:
        raise ValueError("ONION_MANIFEST_PUBLIC_KEY_INVALID")
    protobuf = b"\x08\x01\x12\x20" + public_key
    multihash = b"\x00" + bytes([len(protobuf)]) + protobuf
    return _base58btc(multihash)


def valid_onion_v3(host: str) -> bool:
    """Validate v3 onion checksum, version and base32 encoding."""
    if not isinstance(host, str) or not ONION_RE.fullmatch(host):
        return False
    try:
        decoded = base64.b32decode(host.upper(), casefold=True)
    except Exception:
        return False
    if len(decoded) != 35:
        return False
    public_key, checksum, version = decoded[:32], decoded[32:34], decoded[34]
    expected = hashlib.sha3_256(b".onion checksum" + public_key + bytes([version])).digest()[:2]
    return version == 3 and checksum == expected


def validate_onion_url(value: str) -> urllib.parse.SplitResult:
    if not isinstance(value, str) or len(value) > 512:
        raise ValueError("ONION_URL_INVALID")
    parsed = urllib.parse.urlsplit(value)
    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise ValueError("ONION_URL_PORT_INVALID") from exc
    if ((
        parsed.scheme != "https"
        or not parsed.hostname
        or not parsed.hostname.endswith(".onion")
        or not valid_onion_v3(parsed.hostname[:-6])
        or port != 443
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or (parsed.path and not parsed.path.startswith("/"))
        or parsed.path.startswith("//")
        or not re.fullmatch(r"/[A-Za-z0-9._~!        or not parsed.path.startswith("/")
        or parsed.path.startswith("//")
        or not re.fullmatch(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*", parsed.path)'()*+,;=:@%/-]*", parsed.path or "/")
        or re.search(r"%(?![0-9A-Fa-f]{2})", parsed.path)
        or re.search(r"%(?:0[0-9A-Fa-f]|1[0-9A-Fa-f]|7[fF])", parsed.path)
    )):
        raise ValueError("ONION_URL_MUST_BE_HTTPS_V3")
    return parsed


def verify_peer_manifest(manifest: Any, *, expected_network_id: str, now: int | None = None) -> dict[str, Any]:
    """Verify peer identity, signature, lease and explicit federation opt-in."""
    if not isinstance(manifest, dict):
        raise ValueError("ONION_MANIFEST_INVALID")
    required = {
        "schema", "version", "peer_id", "public_key", "onion_url",
        "network_id", "protocols", "federation_open", "issued_at",
        "expires_at", "remote_code_execution", "private_data_access", "signature",
    }
    if set(manifest) != required:
        raise ValueError("ONION_MANIFEST_FIELDS_INVALID")
    public_hex, signature_hex = manifest["public_key"], manifest["signature"]
    if (not isinstance(public_hex, str) or not re.fullmatch(r"[0-9a-f]{64}", public_hex)
            or not isinstance(signature_hex, str) or not re.fullmatch(r"[0-9a-f]{128}", signature_hex)):
        raise ValueError("ONION_MANIFEST_KEY_OR_SIGNATURE_INVALID")
    public = bytes.fromhex(public_hex)
    if libp2p_ed25519_peer_id(public) != manifest["peer_id"]:
        raise ValueError("ONION_MANIFEST_PEER_ID_MISMATCH")
    parsed = validate_onion_url(manifest["onion_url"])
    onion_public_key = base64.b32decode(parsed.hostname[:-6].upper(), casefold=True)[:32]
    if onion_public_key != public:
        raise ValueError("ONION_MANIFEST_ONION_KEY_MISMATCH")
    if (manifest["schema"] != SCHEMA or isinstance(manifest["version"], bool)
            or not isinstance(manifest["version"], int) or manifest["version"] != VERSION
            or not isinstance(expected_network_id, str)
            or not re.fullmatch(r"[a-f0-9]{64}", expected_network_id)
            or manifest["network_id"] != expected_network_id
            or not isinstance(manifest["protocols"], list)
            or not 1 <= len(manifest["protocols"]) <= 16
            or any(not isinstance(p, str) or not re.fullmatch(r"/[a-zA-Z0-9._/-]{1,96}", p)
                   for p in manifest["protocols"])
            or len(manifest["protocols"]) != len(set(manifest["protocols"]))
            or manifest["federation_open"] is not True
            or manifest["remote_code_execution"] is not False
            or manifest["private_data_access"] is not False):
        raise ValueError("ONION_MANIFEST_POLICY_INVALID")
    issued, expires = manifest["issued_at"], manifest["expires_at"]
    current = int(time.time()) if now is None else now
    if (not isinstance(issued, int) or isinstance(issued, bool)
            or not isinstance(expires, int) or isinstance(expires, bool)
            or issued > current + MAX_CLOCK_SKEW or expires <= current
            or expires <= issued or expires - issued > MAX_MANIFEST_TTL):
        raise ValueError("ONION_MANIFEST_LEASE_INVALID")
    body = {key: value for key, value in manifest.items() if key != "signature"}
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(
            bytes.fromhex(signature_hex), DOMAIN + canonical_json(body)
        )
    except (ValueError, InvalidSignature) as exc:
        raise ValueError("ONION_MANIFEST_SIGNATURE_INVALID") from exc
    return {
        "peer_id": manifest["peer_id"],
        "onion_url": urllib.parse.urlunsplit(parsed),
        "network_id": manifest["network_id"],
        "protocols": list(manifest["protocols"]),
        "status": "CONSENTED_CANDIDATE_HANDSHAKE_REQUIRED",
        "lease_expires_at": expires,
        "identity_status": "SIGNATURE_VERIFIED",
        "public_key": public_hex,
    }


def fetch_onion_registry(url: str, *, socks_host: str = "127.0.0.1",
                         socks_port: int = 9050, timeout: float = 15.0) -> list[dict[str, Any]]:
    """Fetch a public registry through the local Tor SOCKS5 proxy; no redirects."""
    parsed = validate_onion_url(url)
    if not isinstance(socks_port, int) or not 1 <= socks_port <= 65535:
        raise ValueError("TOR_SOCKS_PORT_INVALID")
    try:
        import socks
    except ImportError as exc:
        raise RuntimeError("TOR_OPTIONAL_DEPENDENCY_PYSOCKS_REQUIRED") from exc
    raw = socks.socksocket()
    raw.set_proxy(socks.SOCKS5, addr=socks_host, port=socks_port, rdns=True)
    raw.settimeout(timeout)
    secure = None
    try:
        raw.connect((parsed.hostname, 443))
        secure = ssl.create_default_context().wrap_socket(raw, server_hostname=parsed.hostname)
        path = parsed.path or "/"
        secure.sendall(
            f"GET {path} HTTP/1.1\r\nHost: {parsed.hostname}\r\n"
            "Accept: application/json\r\nConnection: close\r\n"
            "User-Agent: IAOGPT-Onion-Discovery/1\r\n\r\n".encode("ascii")
        )
        response = http.client.HTTPResponse(secure)
        response.begin()
        if response.status != 200:
            raise RuntimeError(f"ONION_REGISTRY_HTTP_{response.status}")
        if response.getheader("Location"):
            raise ValueError("ONION_REGISTRY_REDIRECT_REFUSED")
        body = response.read(MAX_REGISTRY_BYTES + 1)
        if len(body) > MAX_REGISTRY_BYTES:
            raise ValueError("ONION_REGISTRY_RESPONSE_TOO_LARGE")
        payload = json.loads(body)
        manifests = payload.get("manifests") if isinstance(payload, dict) else None
        if not isinstance(manifests, list) or len(manifests) > MAX_MANIFESTS:
            raise ValueError("ONION_REGISTRY_SCHEMA_INVALID")
        return manifests
    finally:
        try:
            (secure if secure is not None else raw).close()
        except OSError:
            pass


class OnionCandidateStore:
    """Atomic local inventory; discovery never silently grants network membership."""

    def __init__(self, path: str | Path):
        self.path = Path(path)

    def load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"schema": "iaogpt-onion-candidate-state", "version": 1, "candidates": {}}
        state = json.loads(self.path.read_text(encoding="utf-8"))
        if (not isinstance(state, dict) or state.get("schema") != "iaogpt-onion-candidate-state"
                or state.get("version") != 1 or not isinstance(state.get("candidates"), dict)):
            raise ValueError("ONION_CANDIDATE_STATE_INVALID")
        return state

    def record(self, candidate: dict[str, Any], *, source: str,
               observed_at: int | None = None) -> None:
        if candidate.get("status") != "CONSENTED_CANDIDATE_HANDSHAKE_REQUIRED":
            raise ValueError("ONION_CANDIDATE_NOT_ELIGIBLE")
        registry = validate_onion_url(source)
        current = int(time.time()) if observed_at is None else observed_at
        state = self.load()
        peer_id = candidate["peer_id"]
        previous = state["candidates"].get(peer_id, {})
        same_identity = previous.get("public_key") == candidate.get("public_key")
        prior_status = previous.get("admission_status") if same_identity else None
        state["candidates"][peer_id] = {
            **candidate, "source_registry": urllib.parse.urlunsplit(registry),
            "first_seen_at": previous.get("first_seen_at", current),
            "last_seen_at": current,
            "admission_status": prior_status if prior_status in {"ACTIVE_LIMITED", "REVOKED", "QUARANTINED"} else "NOT_ADMITTED",
            **({"federation_node_id": previous["federation_node_id"], "admitted_at": previous["admitted_at"]}
               if same_identity and prior_status == "ACTIVE_LIMITED"
               and "federation_node_id" in previous and "admitted_at" in previous else {}),
            **({"revoked_at": previous["revoked_at"]}
               if same_identity and prior_status == "REVOKED" and "revoked_at" in previous else {}),
            **({"last_error_code": previous["last_error_code"], "last_attempt_at": previous["last_attempt_at"]}
               if same_identity and prior_status == "QUARANTINED"
               and "last_error_code" in previous and "last_attempt_at" in previous else {}),
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=".onion-candidates-", dir=str(self.path.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(canonical_json(state) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass


    def mark_admitted(self, peer_id: str, federation_node_id: str, *, admitted_at: int | None = None) -> None:
        state = self.load()
        item = state["candidates"].get(peer_id)
        if not isinstance(item, dict):
            raise ValueError("ONION_CANDIDATE_NOT_FOUND")
        if item.get("admission_status") in {"REVOKED", "QUARANTINED"}:
            raise ValueError("ONION_CANDIDATE_ADMISSION_BLOCKED")
        item["admission_status"] = "ACTIVE_LIMITED"
        item["federation_node_id"] = federation_node_id
        item["admitted_at"] = int(time.time()) if admitted_at is None else admitted_at
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=".onion-candidates-", dir=str(self.path.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(canonical_json(state) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass



    def mark_revoked(self, peer_id: str, *, revoked_at: int | None = None) -> None:
        state = self.load()
        item = state["candidates"].get(peer_id)
        if not isinstance(item, dict):
            raise ValueError("ONION_CANDIDATE_NOT_FOUND")
        item["admission_status"] = "REVOKED"
        item["revoked_at"] = int(time.time()) if revoked_at is None else revoked_at
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=".onion-candidates-", dir=str(self.path.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(canonical_json(state) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass


    def mark_quarantined(self, peer_id: str, reason_code: str, *, observed_at: int | None = None) -> None:
        if not isinstance(reason_code, str) or not re.fullmatch(r"[A-Z0-9_]{1,96}", reason_code):
            raise ValueError("ONION_QUARANTINE_REASON_INVALID")
        state = self.load()
        item = state["candidates"].get(peer_id)
        if not isinstance(item, dict):
            raise ValueError("ONION_CANDIDATE_NOT_FOUND")
        if item.get("admission_status") != "REVOKED":
            item["admission_status"] = "QUARANTINED"
        item["last_error_code"] = reason_code
        item["last_attempt_at"] = int(time.time()) if observed_at is None else observed_at
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=".onion-candidates-", dir=str(self.path.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(canonical_json(state) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass



def _build_http_request(method: str, hostname: str, path: str,
                        payload: dict[str, Any] | None = None) -> bytes:
    """Build a minimal HTTP/1.1 request with real CRLF delimiters."""
    if method not in {"GET", "POST"} or not path.startswith("/") or "\r" in path or "\n" in path:
        raise ValueError("ONION_HTTP_REQUEST_TARGET_INVALID")
    body = canonical_json(payload) if payload is not None else b""
    headers = [
        f"{method} {path} HTTP/1.1",
        f"Host: {hostname}",
        "Accept: application/json",
        "Connection: close",
        "User-Agent: IAOGPT-Dark-P2P/1",
    ]
    if payload is not None:
        headers.extend(["Content-Type: application/json", f"Content-Length: {len(body)}"])
    return ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body


def _tor_json_request(url: str, *, method: str = "GET", payload: dict[str, Any] | None = None,
                      socks_host: str = "127.0.0.1", socks_port: int = 9050,
                      timeout: float = 15.0) -> dict[str, Any]:
    parsed = validate_onion_url(url)
    try:
        import socks
    except ImportError as exc:
        raise RuntimeError("TOR_OPTIONAL_DEPENDENCY_PYSOCKS_REQUIRED") from exc
    raw = socks.socksocket()
    raw.set_proxy(socks.SOCKS5, addr=socks_host, port=socks_port, rdns=True)
    raw.settimeout(timeout)
    secure = None
    try:
        raw.connect((parsed.hostname, 443))
        secure = ssl.create_default_context().wrap_socket(raw, server_hostname=parsed.hostname)
        request = _build_http_request(method, parsed.hostname, parsed.path or "/", payload)
        secure.sendall(request)
        response = http.client.HTTPResponse(secure)
        response.begin()
        if response.status != 200 or response.getheader("Location"):
            raise RuntimeError(f"ONION_FEDERATION_HTTP_{response.status}")
        data = response.read(64 * 1024 + 1)
        if len(data) > 64 * 1024:
            raise ValueError("ONION_FEDERATION_RESPONSE_TOO_LARGE")
        value = json.loads(data)
        if not isinstance(value, dict):
            raise ValueError("ONION_FEDERATION_RESPONSE_INVALID")
        return value
    finally:
        try:
            (secure if secure is not None else raw).close()
        except OSError:
            pass


def assimilate_open_onion_peer(node: Any, candidate: dict[str, Any], *,
                               socks_host: str = "127.0.0.1", socks_port: int = 9050) -> str:
    """Complete opt-in publication + nonce challenge + local READ_ONLY admission."""
    from urllib.parse import urlsplit

    parsed = validate_onion_url(candidate["onion_url"])
    origin = f"https://{parsed.hostname}"
    publication = _tor_json_request(
        origin + "/fed/v1/publication", socks_host=socks_host, socks_port=socks_port
    )
    if not node.verify_publication(publication) or publication.get("consent") is not True:
        raise ValueError("ONION_PEER_PUBLICATION_NOT_CONSENTED_OR_INVALID")
    public_hex = publication.get("public_key")
    if public_hex != candidate.get("public_key"):
        raise ValueError("ONION_PEER_SIGNING_KEY_MISMATCH")
    try:
        public = bytes.fromhex(public_hex)
    except (TypeError, ValueError) as exc:
        raise ValueError("ONION_PEER_PUBLIC_KEY_INVALID") from exc
    if hashlib.sha256(public).hexdigest()[:16] != publication.get("node_id"):
        raise ValueError("ONION_PEER_FEDERATION_IDENTITY_MISMATCH")
    endpoint = publication.get("endpoint")
    endpoint_parsed = urlsplit(endpoint) if isinstance(endpoint, str) else None
    if (endpoint_parsed is None or endpoint_parsed.scheme != "https"
            or endpoint_parsed.hostname != parsed.hostname
            or endpoint_parsed.port not in (None, 443)
            or endpoint_parsed.path != "/fed/v1/message"
            or endpoint_parsed.username or endpoint_parsed.password
            or endpoint_parsed.query or endpoint_parsed.fragment):
        raise ValueError("ONION_PEER_ENDPOINT_MISMATCH")
    nonce = secrets.token_hex(32)
    request_ts = float(node.clock())
    challenge_request = {
        "v": 1, "protocol": "iao-federation", "from": node.node_id,
        "to": publication["node_id"], "nonce": nonce, "ts": request_ts,
    }
    challenge_response = _tor_json_request(
        origin + "/fed/v1/handshake", method="POST", payload=challenge_request,
        socks_host=socks_host, socks_port=socks_port,
    )
    return node.auto_enroll_open_publication(
        publication, challenge_request, challenge_response
    )


def start_onion_federation_discovery(node: Any, state_path: str | Path, *,
                                     registries: list[str] | None = None,
                                     interval: int = 300,
                                     socks_host: str = "127.0.0.1",
                                     socks_port: int = 9050) -> threading.Thread | None:
    """Start the persistent in-process discover/verify/auto-admit supervisor."""
    configured = registries if registries is not None else [
        item.strip() for item in os.getenv("IAOGPT_ONION_REGISTRIES", "").split(",") if item.strip()
    ]
    network_id = os.getenv("IAOGPT_ONION_NETWORK_ID", os.getenv("IAOGPT_NETWORK_ID", ""))
    if not configured:
        print(json.dumps({
            "component": "iaogpt-dark-p2p-assimilation",
            "status": "DISABLED_NO_VOLUNTARY_REGISTRIES",
            "required_config": "IAOGPT_ONION_REGISTRIES",
            "membership_granted": False,
        }, sort_keys=True), flush=True)
        return None
    if not re.fullmatch(r"[a-f0-9]{64}", network_id):
        raise ValueError("IAOGPT_ONION_NETWORK_ID_REQUIRED")
    if not 60 <= interval <= 86400:
        raise ValueError("ONION_DISCOVERY_INTERVAL_INVALID")
    store = OnionCandidateStore(state_path)

    def worker() -> None:
        while True:
            try:
                result = discover_open_onion_peers(
                    configured, store, expected_network_id=network_id,
                    socks_host=socks_host, socks_port=socks_port,
                )
                admitted = 0
                for candidate in result["discovered"]:
                    try:
                        previous = store.load()["candidates"].get(candidate["peer_id"], {})
                        federation_id = previous.get("federation_node_id")
                        enrolled = node.peers.get(federation_id) if isinstance(federation_id, str) else None
                        if (isinstance(enrolled, dict) and enrolled.get("revoked") is True):
                            store.mark_revoked(candidate["peer_id"])
                            continue
                        if previous.get("admission_status") in {"REVOKED", "QUARANTINED"}:
                            continue
                        if (previous.get("admission_status") == "ACTIVE_LIMITED"
                                and isinstance(enrolled, dict)
                                and enrolled.get("revoked") is False
                                and float(enrolled.get("lease_expires_at", 0)) > float(node.clock())):
                            continue
                        peer_id = assimilate_open_onion_peer(
                            node, candidate, socks_host=socks_host, socks_port=socks_port
                        )
                        store.mark_admitted(candidate["peer_id"], peer_id)
                        admitted += 1
                    except ValueError as exc:
                        reason = str(exc)
                        if not re.fullmatch(r"[A-Z0-9_]{1,96}", reason):
                            reason = "ONION_CANDIDATE_REJECTED"
                        try:
                            store.mark_quarantined(candidate["peer_id"], reason)
                        except Exception:
                            pass
                        print(json.dumps({
                            "component": "iaogpt-dark-p2p-assimilation",
                            "peer_id": candidate.get("peer_id"),
                            "status": "QUARANTINED",
                            "error": reason,
                        }, sort_keys=True), flush=True)
                    except Exception as exc:
                        # Tor timeouts, transient HTTP failures, and local runtime
                        # faults must remain retryable; do not permanently quarantine
                        # a peer for a temporary transport outage.
                        print(json.dumps({
                            "component": "iaogpt-dark-p2p-assimilation",
                            "peer_id": candidate.get("peer_id"),
                            "status": "RETRY_PENDING",
                            "error": type(exc).__name__,
                        }, sort_keys=True), flush=True)
                print(json.dumps({
                    "component": "iaogpt-dark-p2p-assimilation",
                    "status": "CYCLE_COMPLETE",
                    "discovered_count": result["discovered_count"],
                    "admitted_count": admitted,
                    "membership_grants": "READ_ONLY_INTERSECTION",
                }, sort_keys=True), flush=True)
            except Exception as exc:
                print(json.dumps({
                    "component": "iaogpt-dark-p2p-assimilation",
                    "status": "CYCLE_FAILED",
                    "error": type(exc).__name__,
                }, sort_keys=True), flush=True)
            time.sleep(interval)

    thread = threading.Thread(target=worker, name="iaogpt-onion-assimilation", daemon=True)
    thread.start()
    return thread


def discover_open_onion_peers(registries: list[str], store: OnionCandidateStore, *,
                              expected_network_id: str, socks_host: str = "127.0.0.1", socks_port: int = 9050) -> dict[str, Any]:
    """Discover only peers listed by configured voluntary registries."""
    if not isinstance(registries, list) or not 1 <= len(registries) <= 32:
        raise ValueError("ONION_REGISTRIES_REQUIRED_OR_LIMIT_EXCEEDED")
    discovered: dict[str, Any] = {}
    errors: list[dict[str, str]] = []
    for registry_url in registries:
        try:
            validate_onion_url(registry_url)
            manifests = fetch_onion_registry(
                registry_url, socks_host=socks_host, socks_port=socks_port
            )
            for manifest in manifests:
                try:
                    candidate = verify_peer_manifest(manifest, expected_network_id=expected_network_id)
                    store.record(candidate, source=registry_url)
                    discovered[candidate["peer_id"]] = candidate
                except (TypeError, ValueError):
                    continue
        except Exception as exc:
            errors.append({"registry": registry_url, "error": type(exc).__name__})
    return {
        "discovered": list(discovered.values()),
        "discovered_count": len(discovered),
        "registry_count": len(registries),
        "errors": errors,
        "admitted_count": 0,
        "membership_granted": False,
        "scope": "VOLUNTARY_PUBLIC_ONION_REGISTRIES_ONLY",
    }



def run_discovery_loop(*, registries: list[str], expected_network_id: str,
                       state_path: str | Path, interval: int = 300,
                       socks_host: str = "127.0.0.1", socks_port: int = 9050) -> None:
    """Persistent discovery supervisor; admission remains a separate handshake."""
    if not isinstance(interval, int) or isinstance(interval, bool) or not 60 <= interval <= 86400:
        raise ValueError("ONION_DISCOVERY_INTERVAL_INVALID")
    store = OnionCandidateStore(state_path)
    while True:
        try:
            result = discover_open_onion_peers(
                registries, store, expected_network_id=expected_network_id,
                socks_host=socks_host, socks_port=socks_port,
            )
            print(json.dumps({
                "component": "iaogpt-dark-p2p-onion-discovery",
                "status": "CYCLE_COMPLETE",
                "discovered_count": result["discovered_count"],
                "admitted_count": result["admitted_count"],
                "registry_count": result["registry_count"],
                "errors": result["errors"],
                "membership_granted": False,
            }, sort_keys=True), flush=True)
        except Exception as exc:
            print(json.dumps({
                "component": "iaogpt-dark-p2p-onion-discovery",
                "status": "CYCLE_FAILED",
                "error": type(exc).__name__,
                "membership_granted": False,
            }, sort_keys=True), flush=True)
        time.sleep(interval)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", action="append", default=[])
    parser.add_argument("--interval", type=int, default=int(os.getenv("IAOGPT_ONION_DISCOVERY_INTERVAL", "300")))
    parser.add_argument("--state-file", default=os.getenv(
        "IAOGPT_ONION_DISCOVERY_STATE", "/var/lib/iaogpt/onion-candidates.json"
    ))
    parser.add_argument("--socks-host", default=os.getenv("IAOGPT_TOR_SOCKS_HOST", "127.0.0.1"))
    parser.add_argument("--socks-port", type=int, default=int(os.getenv("IAOGPT_TOR_SOCKS_PORT", "9050")))
    args = parser.parse_args()
    registries = args.registry or [
        item.strip() for item in os.getenv("IAOGPT_ONION_REGISTRIES", "").split(",") if item.strip()
    ]
    expected_network_id = os.getenv("IAOGPT_NETWORK_ID", "")
    if not registries or not re.fullmatch(r"[a-f0-9]{64}", expected_network_id):
        parser.error("configure --registry/IAOGPT_ONION_REGISTRIES and IAOGPT_NETWORK_ID")
    run_discovery_loop(
        registries=registries, expected_network_id=expected_network_id,
        state_path=args.state_file, interval=args.interval,
        socks_host=args.socks_host, socks_port=args.socks_port,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
