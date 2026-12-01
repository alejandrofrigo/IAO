"""Federation discovery and identity verification with trust enrollment closed.

Discovery is only a lead. Public HTTPS peers require connection-bound mTLS
attestation before enrollment can proceed. Tor v3 peers can prove control of a
consented, signed onion publication through a fresh Ed25519 challenge over
Tor's authenticated onion-service transport. Such peers may be enrolled
automatically with zero inbound capability grants; identity proof never grants
private-data access or remote code execution.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import math
import os
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

MAX_PEERS_PER_CYCLE = 20
ONION_VERIFICATION_TTL_SECONDS = 600


def _write_registry(path: Path, data: dict[str, Any]) -> None:
    """Atomically persist the candidate registry without following symlinks."""
    path = Path(path)
    parent = path.parent
    if path.is_symlink():
        raise RuntimeError("EXTERNAL_NETWORK_REGISTRY_SYMLINK_REFUSED")
    absolute_parent = parent.absolute()
    # Inspect existing ancestors BEFORE mkdir: mkdir(parents=True) would
    # otherwise follow a symlink and could create directories outside state.
    if any(
        component.is_symlink()
        for component in (absolute_parent, *absolute_parent.parents)
    ):
        raise RuntimeError("EXTERNAL_NETWORK_REGISTRY_PARENT_REFUSED")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not parent.is_dir() or any(
        component.is_symlink()
        for component in (absolute_parent, *absolute_parent.parents)
    ):
        raise RuntimeError("EXTERNAL_NETWORK_REGISTRY_PARENT_REFUSED")
    fd, temporary_name = tempfile.mkstemp(
        prefix=".iao-federation-registry-", dir=str(parent)
    )
    temporary = Path(temporary_name)
    try:
        os.fchmod(fd, 0o600)
        payload = (json.dumps(data, sort_keys=True, ensure_ascii=False) + "\n").encode()
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if path.is_symlink():
            raise RuntimeError("EXTERNAL_NETWORK_REGISTRY_SYMLINK_REFUSED")
        os.replace(temporary, path)
        os.chmod(path, 0o600)
        try:
            dir_fd = os.open(parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except Exception:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise


def _is_tor_v3_hostname(host: str) -> bool:
    """Validate the v3 onion address checksum and version, not just its alphabet."""
    label = host[:-6] if host.endswith(".onion") else ""
    if len(label) != 56 or any(ch not in "abcdefghijklmnopqrstuvwxyz234567" for ch in label):
        return False
    try:
        decoded = base64.b32decode(label.upper())
    except (ValueError, base64.binascii.Error):
        return False
    if len(decoded) != 35 or decoded[34] != 3:
        return False
    expected = hashlib.sha3_256(
        b".onion checksum" + decoded[:32] + b"\x03"
    ).digest()[:2]
    return decoded[32:34] == expected


def _origin(value: Any) -> str:
    """Validate a public HTTPS origin or a Tor v3 onion HTTP origin."""
    if not isinstance(value, str) or not 1 <= len(value) <= 2048:
        raise ValueError("INVALID_DISCOVERED_ORIGIN")
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("INVALID_DISCOVERED_ORIGIN") from exc
    if (not host or parsed.username or parsed.password
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise ValueError("INVALID_DISCOVERED_ORIGIN")
    host = host.lower()
    if host.endswith(".onion"):
        if (parsed.scheme != "http" or not _is_tor_v3_hostname(host)
                or port not in (None, 80)):
            raise ValueError("INVALID_DISCOVERED_ONION_ORIGIN")
        return "http://" + host
    if parsed.scheme != "https" or port not in (None, 443):
        raise ValueError("INVALID_DISCOVERED_ORIGIN")
    try:
        address = ipaddress.ip_address(host)
        if not address.is_global:
            raise ValueError("NON_PUBLIC_DISCOVERED_ADDRESS")
    except ValueError as exc:
        if str(exc) == "NON_PUBLIC_DISCOVERED_ADDRESS":
            raise
    return "https://" + parsed.netloc


def _enroll_one(fed_node, candidate: dict[str, Any]) -> dict[str, Any]:
    """Fail closed until a connection-bound mutual-TLS verifier is integrated.

    Ed25519 proves key possession and the pinned HTTPS client protects the
    transport to this client. Neither proves that the remote server required
    and validated this client's certificate. Optional client-certificate
    configuration is not remote mTLS attestation, so no remote handshake,
    contract fetch, or peer enrollment is allowed here.
    """
    raise RuntimeError("TRUSTED_TRANSPORT_VERIFIER_NOT_INTEGRATED")


def _append_cycle_audit(state_dir: Path, summary: dict[str, Any]) -> None:
    """Append a private audit record without following symlinked paths."""
    import stat

    state_dir = Path(state_dir)
    absolute_dir = state_dir.absolute()
    # Check ancestors before creating anything, so a symlinked parent cannot
    # redirect mkdir(parents=True) into an unrelated directory.
    if any(
        component.is_symlink()
        for component in (absolute_dir, *absolute_dir.parents)
    ):
        raise RuntimeError("FEDERATION_AUDIT_DIRECTORY_REFUSED")
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not state_dir.is_dir() or any(
        component.is_symlink()
        for component in (absolute_dir, *absolute_dir.parents)
    ):
        raise RuntimeError("FEDERATION_AUDIT_DIRECTORY_REFUSED")
    audit_path = state_dir / "federation-autonomous.jsonl"
    if audit_path.is_symlink():
        raise RuntimeError("FEDERATION_AUDIT_FILE_REFUSED")
    flags = os.O_CREAT | os.O_APPEND | os.O_WRONLY
    flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(audit_path, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RuntimeError("FEDERATION_AUDIT_FILE_REFUSED")
        os.fchmod(fd, 0o600)
        record = {
            "timestamp": time.time(),
            "event": "FEDERATION_AUTOJOIN_CYCLE",
            **summary,
        }
        os.write(fd, (json.dumps(record, sort_keys=True) + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)


def _verify_tor_onion_candidate(fed_node, candidate: dict[str, Any]) -> dict[str, Any]:
    """Verify a consented onion publication with a fresh Ed25519 challenge.

    Tor v3 onion services provide an authenticated encrypted transport to the
    service address. The signed publication binds that address to the IAO
    Ed25519 identity; the fresh challenge proves the service still controls
    the advertised key. This verifies identity/connectivity only, not trust.
    """
    from omega.federation import Node, verify_identity_challenge
    from omega.federation_transport import post_onion_federation_json

    publication = candidate.get("identity_publication")
    if (not isinstance(publication, dict)
            or not Node.verify_publication(publication)
            or publication.get("consent") is not True):
        raise ValueError("ONION_PUBLICATION_NOT_TRUSTED")
    peer_id = publication.get("node_id")
    if peer_id != candidate.get("node_id"):
        raise ValueError("ONION_PUBLICATION_ID_MISMATCH")
    origin = _origin(candidate.get("origin"))
    if not origin.startswith("http://"):
        raise ValueError("ONION_TRANSPORT_REQUIRED")
    endpoint = publication.get("endpoint")
    if endpoint != origin + "/fed/v1/message":
        raise ValueError("ONION_ENDPOINT_BINDING_MISMATCH")
    lease = publication.get("lease_expires_at")
    issued = publication.get("issued_at")
    now = time.time()
    if (isinstance(lease, bool) or not isinstance(lease, (int, float))
            or isinstance(issued, bool) or not isinstance(issued, (int, float))
            or not math.isfinite(float(lease)) or not math.isfinite(float(issued))
            or issued < now - 86_400 or not lease > now or issued > now + 60
            or lease > now + 86_400 or lease <= issued):
        raise ValueError("ONION_PUBLICATION_EXPIRED_OR_INVALID")

    nonce = os.urandom(32).hex()
    request_ts = time.time()
    challenge = {
        "v": 1,
        "protocol": "iao-federation",
        "from": fed_node.node_id,
        "to": peer_id,
        "nonce": nonce,
        "ts": request_ts,
    }
    try:
        status, response = post_onion_federation_json(
            origin + "/fed/v1/handshake",
            challenge,
            timeout=12.0,
            max_bytes=65_536,
        )
    except Exception as exc:
        raise RuntimeError("ONION_CHALLENGE_TRANSPORT_FAILED") from exc
    if status != 200 or not isinstance(response, dict):
        raise RuntimeError("ONION_CHALLENGE_REJECTED")

    identity = {
        "protocol": "iao-federation",
        "version": 1,
        "node_id": peer_id,
        "public_key": publication.get("public_key"),
    }
    verified = verify_identity_challenge(
        identity,
        response,
        requester_id=fed_node.node_id,
        nonce=nonce,
        request_ts=request_ts,
        now=time.time(),
        skew=60.0,
    )
    if verified.get("ok") is not True:
        raise RuntimeError("ONION_CHALLENGE_SIGNATURE_INVALID")
    return {
        "peer_id": peer_id,
        "public_key": publication["public_key"],
        "verified_at": time.time(),
    }


def _enroll_consented_onion_peer(fed_node, item: dict[str, Any], proof: dict[str, Any]) -> str:
    """Enroll a Tor v3 peer only after signed consent and a fresh key challenge.

    Enrollment records the peer and its READ_ONLY offer. It grants the peer no
    inbound capabilities, private data access, or remote execution authority.
    A local revocation is terminal until an operator explicitly reverses it.
    """
    publication = item["identity_publication"]
    peer_id = proof["peer_id"]
    public_raw = bytes.fromhex(proof["public_key"])
    encoded_key = base64.b64encode(public_raw).decode("ascii")
    existing = fed_node.peers.get(peer_id)
    if isinstance(existing, dict):
        if existing.get("pubkey") != encoded_key:
            raise ValueError("ENROLLED_PEER_KEY_CHANGED")
        if existing.get("revoked") is True:
            return "LOCAL_REVOCATION_PRESERVED"

    advertised = publication.get("capabilities")
    if not isinstance(advertised, list):
        advertised = []
    local_served = set(getattr(fed_node, "served", ()))
    capabilities = sorted({
        value for value in advertised
        if isinstance(value, str) and value in local_served
    })
    if not capabilities:
        return "NO_SHARED_READ_ONLY_CAPABILITIES"

    contract = {
        "peer_id": peer_id,
        "pubkey": encoded_key,
        "capabilities": capabilities,
        "lease_expires_at": float(publication["lease_expires_at"]),
        "rate_limit_per_min": 30,
        "endpoint": publication["endpoint"],
    }
    fed_node._validate_peer_contract(contract)
    prior_grants = (
        list(existing.get("granted_capabilities", []))
        if isinstance(existing, dict) else []
    )
    fed_node.enroll(contract, granted_capabilities=prior_grants)
    enrolled_peer = fed_node.peers.get(peer_id)
    if not isinstance(enrolled_peer, dict) or enrolled_peer.get("revoked") is True:
        raise RuntimeError("ENROLLMENT_NOT_PERSISTED")
    if enrolled_peer.get("pubkey") != encoded_key:
        raise RuntimeError("ENROLLMENT_KEY_MISMATCH")
    return (
        "RENEWED_EXISTING_ENROLLMENT"
        if isinstance(existing, dict) else "AUTO_ENROLLED_CONSENTED_TOR_V3"
    )


def run_discovered_cycle(fed_node, state_dir: Path, registry_path: Path) -> dict[str, Any]:
    """Verify and enroll consented Tor v3 peers with zero inbound privilege."""
    if registry_path.is_symlink():
        raise RuntimeError("EXTERNAL_NETWORK_REGISTRY_SYMLINK_REFUSED")
    if not registry_path.is_file():
        return {"status": "NO_INVENTORY", "checked": 0, "enrolled": 0}
    data = json.loads(registry_path.read_text(encoding="utf-8"))
    if (not isinstance(data, dict) or data.get("schema") != 1
            or not isinstance(data.get("candidates"), dict)):
        raise RuntimeError("EXTERNAL_NETWORK_REGISTRY_INVALID")
    now = time.time()
    for item in data["candidates"].values():
        if (not isinstance(item, dict)
                or item.get("source") != "tor_onion_directories"
                or item.get("identity_verified") is not True):
            continue
        publication = item.get("identity_publication")
        verified_at = item.get("verified_at")
        lease = publication.get("lease_expires_at") if isinstance(publication, dict) else None
        fresh = (
            isinstance(verified_at, (int, float))
            and not isinstance(verified_at, bool)
            and math.isfinite(float(verified_at))
            and float(verified_at) <= now + 60
            and now - float(verified_at) <= ONION_VERIFICATION_TTL_SECONDS
            and isinstance(lease, (int, float))
            and not isinstance(lease, bool)
            and math.isfinite(float(lease))
            and float(lease) > now
        )
        if not fresh:
            item["status"] = "STALE_UNVERIFIED"
            item["identity_verified"] = False
            item["identity_verification"] = "REVERIFICATION_REQUIRED"
            item["enrollment_status"] = "REVERIFICATION_REQUIRED"
    candidate_items = [
        item for item in data["candidates"].values()
        if isinstance(item, dict)
        and item.get("status") in {"DISCOVERED_UNVERIFIED", "STALE_UNVERIFIED"}
        and item.get("identity_verified") is not True
    ]
    raw_cursor = data.get("federation_candidate_cursor", 0)
    cursor = (
        raw_cursor % len(candidate_items)
        if candidate_items and isinstance(raw_cursor, int)
        and not isinstance(raw_cursor, bool) and raw_cursor >= 0
        else 0
    )
    ordered_candidates = candidate_items[cursor:] + candidate_items[:cursor]
    candidates = ordered_candidates[:MAX_PEERS_PER_CYCLE]
    if candidate_items:
        data["federation_candidate_cursor"] = (
            cursor + len(candidates)
        ) % len(candidate_items)
    checked = enrolled = renewed = failed = blocked = verified_count = 0
    for item in candidates:
        checked += 1
        if (item.get("source") == "tor_onion_directories"
                and isinstance(item.get("identity_publication"), dict)):
            try:
                proof = _verify_tor_onion_candidate(fed_node, item)
                enrollment = _enroll_consented_onion_peer(fed_node, item, proof)
                is_enrolled = enrollment in {
                    "AUTO_ENROLLED_CONSENTED_TOR_V3",
                    "ALREADY_ENROLLED",
                    "RENEWED_EXISTING_ENROLLMENT",
                }
                item.update({
                    "status": "ENROLLED_READ_ONLY" if is_enrolled else "IDENTITY_VERIFIED_UNENROLLED",
                    "identity_verified": True,
                    "identity_verification": "TOR_V3_ED25519_CHALLENGE_VERIFIED",
                    "enrollment_status": enrollment,
                    "verified_at": proof["verified_at"],
                    "verified_public_key": proof["public_key"],
                    "enrolled": is_enrolled,
                    "granted_capabilities": [],
                    "remote_code_execution": False,
                    "private_data_access": False,
                })
                verified_count += 1
                if enrollment == "AUTO_ENROLLED_CONSENTED_TOR_V3":
                    enrolled += 1
                elif enrollment == "RENEWED_EXISTING_ENROLLMENT":
                    renewed += 1
            except Exception as exc:
                existing_peer = fed_node.peers.get(item.get("node_id"))
                try:
                    expected_encoded_key = base64.b64encode(
                        bytes.fromhex(item["identity_publication"]["public_key"])
                    ).decode("ascii")
                except (KeyError, TypeError, ValueError):
                    expected_encoded_key = None
                existing_active = (
                    expected_encoded_key is not None
                    and isinstance(existing_peer, dict)
                    and existing_peer.get("revoked") is not True
                    and existing_peer.get("pubkey") == expected_encoded_key
                )
                item["identity_verification"] = "FAILED"
                item["enrollment_status"] = (
                    "REVERIFICATION_FAILED_EXISTING_ENROLLMENT_RETAINED"
                    if existing_active else "IDENTITY_VERIFICATION_FAILED"
                )
                item["verification_error"] = (
                    str(exc) if str(exc).startswith("ONION_")
                    else type(exc).__name__
                )
                item["identity_verified"] = False
                item["enrolled"] = existing_active
                if existing_active:
                    item["status"] = "STALE_UNVERIFIED"
                item["granted_capabilities"] = []
                item["remote_code_execution"] = False
                item["private_data_access"] = False
                failed += 1
        else:
            # Public HTTPS peers remain blocked until a connection-bound mTLS
            # verifier exists. Raw libp2p/IPFS peers are inventory only.
            item["enrollment_status"] = (
                "BLOCKED_TRUSTED_TRANSPORT_VERIFIER_NOT_INTEGRATED"
            )
            item["identity_verification"] = "NOT_PERFORMED"
            item["enrolled"] = False
            item["identity_verified"] = False
            item["granted_capabilities"] = []
            item["remote_code_execution"] = False
            item["private_data_access"] = False
            blocked += 1
    _write_registry(registry_path, data)
    summary = {
        "status": "COMPLETED", "checked": checked,
        "enrolled": enrolled, "renewed": renewed, "verified": verified_count,
        "failed": failed, "blocked": blocked,
        "inbound_capabilities_granted": 0,
    }
    _append_cycle_audit(state_dir, summary)
    return summary
