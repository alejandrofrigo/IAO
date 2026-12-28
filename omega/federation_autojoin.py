"""Policy-driven admission of discovered, explicitly consenting federation peers.

Discovery is never trust. Automatic BASIC admission requires a fresh signed
publication, an exact endpoint binding, explicit remote consent and a nonce-
bound Ed25519 proof of possession. Newly discovered peers receive only the
locally configured READ_ONLY intersection; they never receive code execution,
private-data access or write capabilities.
"""
from __future__ import annotations

import json
import os
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

INTERVAL_SECONDS = 300
MAX_DISCOVERED_PER_CYCLE = 128
MAX_REGISTRY_BYTES = 4 * 1024 * 1024
# Official OpenAI origins are probed only for the public, signed federation
# publication. No API key, model request, or hosted tool call is involved.
OPENAI_FEDERATION_SEED_ORIGINS = ("https://openai.com", "https://api.openai.com")
_LOCK = threading.Lock()
_STARTED = False


def _record(state_dir: Path, event: str, **details: object) -> None:
    path = state_dir / "federation-autojoin.jsonl"
    entry = {"time": datetime.now(timezone.utc).isoformat(),
             "event": event, **details}
    state_dir.mkdir(parents=True, exist_ok=True)
    with _LOCK:
        fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        try:
            os.write(fd, (json.dumps(entry, sort_keys=True) + "\n").encode())
        finally:
            os.close(fd)


def _origin(node: dict) -> str:
    raw = node.get("url") or node.get("origin") or node.get("endpoint") or node.get("base_url")
    if not isinstance(raw, str) or not raw or len(raw) > 2048:
        raise ValueError("NODE_ORIGIN_MISSING")
    parsed = urlsplit(raw)
    onion = (
        parsed.scheme == "http" and isinstance(parsed.hostname, str)
        and parsed.hostname.endswith(".onion")
        and len(parsed.hostname) == 62
        and all(ch in "abcdefghijklmnopqrstuvwxyz234567" for ch in parsed.hostname[:-6])
        and parsed.port in (None, 80)
    )
    https = (
        parsed.scheme == "https" and bool(parsed.hostname)
        and parsed.port in (None, 443)
    )
    if (not (https or onion) or parsed.username or parsed.password
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise ValueError("NODE_ORIGIN_INVALID")
    return f"{parsed.scheme}://{parsed.netloc}"


def _fetch_publication(origin: str, path: str, *, onion: bool, tor_only: bool):
    url = origin + path
    if onion:
        from omega.federation_transport import fetch_onion_json
        return 200, fetch_onion_json(url, timeout=12, max_bytes=65_536)
    if tor_only:
        from omega.federation_transport import fetch_tor_https_json
        return 200, fetch_tor_https_json(url, timeout=12, max_bytes=65_536)
    from omega.federation_transport import get_public_federation_json
    return get_public_federation_json(url, timeout=8, max_bytes=65_536)


def _post_challenge(origin: str, challenge: dict, *, onion: bool, tor_only: bool):
    url = origin + "/fed/v1/handshake"
    if onion:
        from omega.federation_transport import post_onion_federation_json
        return post_onion_federation_json(url, challenge, timeout=8, max_bytes=65_536)
    if tor_only:
        from omega.federation_transport import post_tor_https_json
        return post_tor_https_json(url, challenge, timeout=8, max_bytes=65_536)
    from omega.federation_transport import post_public_federation_handshake
    return post_public_federation_handshake(url, challenge, timeout=8, max_bytes=65_536)


def _verified_remote(fed_node, node: dict):
    origin = _origin(node)
    expected_id = node.get("id") or node.get("node_id")
    openai_seed = (
        node.get("source") == "openai_official_seed"
        and origin in OPENAI_FEDERATION_SEED_ORIGINS
    )
    # A libp2p PeerID or another transport-native identifier is not an
    # IAOGPT application node ID. In that case the signed publication is the
    # application identity authority; transport identity is verified by its
    # own adapter and is never silently equated with the application key.
    if expected_id is not None and (
        not isinstance(expected_id, str) or len(expected_id) != 16
        or any(ch not in "0123456789abcdef" for ch in expected_id)
    ):
        expected_id = None
    if not openai_seed and expected_id is None and not node.get("discovery_peer_id"):
        raise ValueError("DISCOVERED_NODE_ID_INVALID")

    parsed = urlsplit(origin)
    onion = parsed.scheme == "http"
    tor_only = os.environ.get("IAO_FEDERATION_TOR_ONLY", "").strip().lower() in {
        "1", "true", "yes", "on",
    }
    publication = None
    errors = []
    for path in ("/.well-known/iao-federation.json", "/fed/v1/publication"):
        try:
            status, value = _fetch_publication(
                origin, path, onion=onion, tor_only=tor_only,
            )
            if status == 200 and isinstance(value, dict):
                publication = value
                break
            errors.append("HTTP_" + str(status))
        except Exception as exc:
            errors.append(getattr(exc, "code", type(exc).__name__))
    if publication is None:
        raise ValueError("PUBLICATION_UNAVAILABLE:" + ",".join(errors))
    if not fed_node.verify_publication(publication):
        raise ValueError("PUBLICATION_SIGNATURE_INVALID")
    if publication.get("consent") is not True:
        raise ValueError("REMOTE_OPERATOR_CONSENT_REQUIRED")
    published_id = publication.get("node_id")
    if (not isinstance(published_id, str) or len(published_id) != 16
            or any(ch not in "0123456789abcdef" for ch in published_id)):
        raise ValueError("PUBLICATION_NODE_ID_INVALID")
    if expected_id is not None and published_id != expected_id:
        raise ValueError("DISCOVERY_IDENTITY_MISMATCH")
    discovery_peer_id = node.get("discovery_peer_id")
    if discovery_peer_id and expected_id is None:
        # A transport-native PeerID is not an IAOGPT application node ID.
        # Auto-admission is allowed only when the remote's signed publication
        # explicitly binds that transport identity to its application key.
        bindings = publication.get("transport_identities", [])
        if (not isinstance(bindings, list)
                or discovery_peer_id not in bindings):
            raise ValueError("DISCOVERY_TRANSPORT_ID_UNBOUND")
    if publication.get("endpoint") != origin + "/fed/v1/message":
        raise ValueError("PUBLIC_ENDPOINT_MISMATCH")

    challenge = {
        "v": 1, "protocol": "iao-federation",
        "from": fed_node.node_id, "to": published_id,
        "nonce": secrets.token_hex(32), "ts": float(fed_node.clock()),
    }
    status, proof = _post_challenge(
        origin, challenge, onion=onion, tor_only=tor_only,
    )
    if status != 200 or not isinstance(proof, dict):
        raise ValueError("REMOTE_CHALLENGE_FAILED")
    return publication, challenge, proof


def _persist_basic_admission_accreditation(
    fed_node, peer_id: str, publication: dict, challenge: dict, proof: dict,
    state_dir: Path,
) -> dict:
    """Persist BASIC accreditation only after both sides' signed consent and proof verify."""
    import base64
    import hashlib
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from omega.audit import canonical_json
    from omega.federation import _verify, node_id_of
    from omega.peer_accreditation import evaluate_peer_accreditation

    if not fed_node.verify_publication(publication) or publication.get("consent") is not True:
        raise ValueError("BASIC_ACCREDITATION_REMOTE_CONSENT_INVALID")
    remote_public = bytes.fromhex(publication["public_key"])
    if len(remote_public) != 32 or node_id_of(remote_public) != peer_id:
        raise ValueError("BASIC_ACCREDITATION_REMOTE_IDENTITY_INVALID")
    nonce = challenge.get("nonce") if isinstance(challenge, dict) else None
    if (challenge.get("from") != fed_node.node_id or challenge.get("to") != peer_id
            or not isinstance(nonce, str) or len(nonce) != 64
            or proof.get("from") != peer_id or proof.get("to") != fed_node.node_id
            or proof.get("nonce") != nonce
            or proof.get("request_ts") != float(challenge.get("ts", -1))
            or not _verify(remote_public, proof)):
        raise ValueError("BASIC_ACCREDITATION_REMOTE_CHALLENGE_INVALID")

    peer = getattr(fed_node, "peers", {}).get(peer_id)
    if not isinstance(peer, dict) or peer.get("revoked") is True:
        raise ValueError("BASIC_ACCREDITATION_MEMBERSHIP_NOT_PERSISTED")
    lease_expires_at = peer.get("lease_expires_at")
    if (not isinstance(lease_expires_at, (int, float)) or isinstance(lease_expires_at, bool)
            or float(lease_expires_at) <= float(fed_node.clock())):
        raise ValueError("BASIC_ACCREDITATION_MEMBERSHIP_LEASE_INVALID")

    local_public = fed_node.key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    if node_id_of(local_public) != fed_node.node_id:
        raise ValueError("BASIC_ACCREDITATION_LOCAL_IDENTITY_INVALID")
    acceptance_body = {
        "schema": "IAOGPT_BILATERAL_BASIC_ADMISSION_V1",
        "protocol": "iao-federation",
        "from": fed_node.node_id,
        "to": peer_id,
        "accepted_at": float(fed_node.clock()),
        "lease_expires_at": float(lease_expires_at),
        "remote_publication_sha256": hashlib.sha256(canonical_json(publication)).hexdigest(),
        "remote_challenge_proof_sha256": hashlib.sha256(canonical_json(proof)).hexdigest(),
        "challenge_nonce_sha256": hashlib.sha256(nonce.encode("ascii")).hexdigest(),
        "granted_capabilities": sorted(peer.get("granted_capabilities", [])),
    }
    local_signature = base64.b64encode(
        fed_node.key.sign(canonical_json(acceptance_body))
    ).decode("ascii")
    Ed25519PublicKey.from_public_bytes(local_public).verify(
        base64.b64decode(local_signature, validate=True),
        canonical_json(acceptance_body),
    )
    attestation = {
        "body": acceptance_body,
        "public_key": local_public.hex(),
        "signature": local_signature,
        "remote_publication_signature": publication.get("sig"),
        "remote_challenge_signature": proof.get("sig"),
    }
    accreditation = evaluate_peer_accreditation({
        "discovered": True,
        "reachable": True,
        "transport_authenticated": True,
        "identity_key_binding_verified": True,
        "bilateral_consent_signed": True,
        "nonce_challenge_verified": True,
        "membership_lease_persisted": True,
    })
    if accreditation.get("level") != "BASIC_MEMBER":
        raise ValueError("BASIC_ACCREDITATION_EVALUATION_FAILED")
    record = {
        "peer_id": peer_id,
        "discovery_status": "DISCOVERED",
        "transport_status": "BILATERAL_ADMISSION_VERIFIED",
        "authenticated": True,
        "member": True,
        "accreditation": accreditation,
        "membership_attestation": attestation,
        "transport_results": [{
            "transport": "https_or_tor_federation",
            "endpoint": peer.get("endpoint"),
            "status": "BILATERAL_ADMISSION_VERIFIED",
        }],
    }
    _persist_transport_accreditation(Path(state_dir), peer_id, record)
    return record


def _auto_admit(fed_node, node: dict, state_dir: Path) -> str:
    """Auto-admit a locally pre-authorized pinned peer, retaining its grant policy."""
    # Reject local privilege escalation before making any outbound request.
    grants = node.get("auto_grants", [])
    clean_grants = fed_node._clean_grants(grants)
    publication, challenge, proof = _verified_remote(fed_node, node)
    accepted_id = fed_node.enroll_verified_publication(
        publication, challenge, proof, granted_capabilities=clean_grants,
    )
    if getattr(fed_node, "key", None) is not None:
        try:
            _persist_basic_admission_accreditation(
                fed_node, accepted_id, publication, challenge, proof, state_dir,
            )
        except Exception as exc:
            _record(state_dir, "AUTOJOIN_BASIC_ACCREDITATION_PENDING",
                    peer_id=accepted_id, reason=type(exc).__name__)
    else:
        _record(state_dir, "AUTOJOIN_BASIC_ACCREDITATION_PENDING",
                peer_id=accepted_id, reason="LOCAL_SIGNING_KEY_UNAVAILABLE")
    return accepted_id


def _candidate_cursor_key(candidate: dict) -> str:
    return "|".join((
        str(candidate.get("discovery_peer_id") or candidate.get("id") or ""),
        str(candidate.get("origin") or ""),
    ))


def _select_candidate_batch(candidates: list[dict], state_dir: Path) -> list[dict]:
    """Rotate a bounded batch so large discovery sets do not starve later peers."""
    if len(candidates) <= MAX_DISCOVERED_PER_CYCLE:
        return candidates
    cursor_path = state_dir / "federation-autojoin-cursor.json"
    if cursor_path.is_symlink():
        raise ValueError("AUTOJOIN_CURSOR_SYMLINK_REFUSED")
    last_key = None
    if cursor_path.is_file():
        try:
            cursor = json.loads(cursor_path.read_text(encoding="utf-8"))
            if isinstance(cursor, dict) and isinstance(cursor.get("last_key"), str):
                last_key = cursor["last_key"]
        except (OSError, ValueError):
            last_key = None
    start = 0
    if last_key is not None:
        for index, item in enumerate(candidates):
            if _candidate_cursor_key(item) == last_key:
                start = (index + 1) % len(candidates)
                break
    batch = [
        candidates[(start + offset) % len(candidates)]
        for offset in range(MAX_DISCOVERED_PER_CYCLE)
    ]
    state_dir.mkdir(parents=True, exist_ok=True)
    cursor_path.write_text(
        json.dumps({"last_key": _candidate_cursor_key(batch[-1])}, sort_keys=True),
        encoding="utf-8",
    )
    return batch


def _discovered_candidates(state_dir: Path) -> list[dict]:
    """Read bounded, untrusted discovery candidates; never treat registry data as trust."""
    path = state_dir / "external-network" / "registry.json"
    if path.is_symlink():
        raise ValueError("DISCOVERY_REGISTRY_SYMLINK_REFUSED")
    selected = []
    if path.is_file():
        if path.stat().st_size > MAX_REGISTRY_BYTES:
            raise ValueError("DISCOVERY_REGISTRY_TOO_LARGE")
        document = json.loads(path.read_text(encoding="utf-8"))
        candidates = document.get("candidates") if isinstance(document, dict) else None
        if not isinstance(candidates, dict):
            raise ValueError("DISCOVERY_REGISTRY_INVALID")
        for candidate in candidates.values():
            # Discovery is a request to be found, not proof of IAOGPT protocol
            # compatibility. Keep every well-formed, addressable peer as a
            # candidate and attempt the public federation negotiation below.
            # Unsupported peers remain candidates/quarantined; they are never
            # silently discarded merely because their protocol is unfamiliar.
            if not isinstance(candidate, dict):
                continue
            node_id = candidate.get("node_id") or candidate.get("peer_id")
            origin = candidate.get("origin") or candidate.get("url") or candidate.get("endpoint")
            if not isinstance(node_id, str) or not node_id or len(node_id) > 256:
                continue
            application_id = (
                node_id if len(node_id) == 16
                and all(ch in "0123456789abcdef" for ch in node_id) else None
            )
            endpoints = candidate.get("endpoints", [])
            multiaddrs = candidate.get("multiaddrs", [])
            if not isinstance(endpoints, list):
                endpoints = []
            if not isinstance(multiaddrs, list):
                multiaddrs = []
            # Preserve transport-native candidates even when they do not expose
            # an HTTP federation endpoint. A matching local adapter can process
            # them later; they must not disappear from accreditation accounting.
            if not isinstance(origin, str):
                origin = None
            if origin is None and not endpoints and not multiaddrs:
                continue
            selected.append({
                "id": application_id, "discovery_peer_id": node_id,
                "origin": origin, "endpoints": endpoints[:64],
                "multiaddrs": multiaddrs[:64], "auto_grants": [],
                "discovery_status": str(candidate.get("status") or "DISCOVERED"),
                "protocol_compatible_hint": candidate.get("protocol_compatible"),
                "negotiation_required": True,
                "adapter_pending": origin is None,
            })
    # OpenAI is a discovery seed, not a trusted peer. It is enrolled only if
    # its own origin publishes explicit signed consent and answers the nonce
    # challenge. The publication supplies its node ID; absence is a hard stop.
    known_origins = {item["origin"] for item in selected if item.get("origin")}
    for origin in OPENAI_FEDERATION_SEED_ORIGINS:
        if origin not in known_origins:
            selected.append({
                "id": None, "origin": origin, "auto_grants": [],
                "source": "openai_official_seed",
            })
    # Stable ordering prevents discovery-source order from starving later peers.
    selected.sort(key=lambda item: (str(item.get("id") or item.get("discovery_peer_id") or ""), str(item.get("origin") or "")))
    return _select_candidate_batch(selected, state_dir)


def _persist_transport_accreditation(state_dir: Path, peer_key: str, record: dict) -> None:
    """Persist the latest progressive transport evidence without granting membership."""
    path = state_dir / "peer-accreditation" / "records.json"
    if path.is_symlink():
        raise ValueError("PEER_ACCREDITATION_LEDGER_SYMLINK_REFUSED")
    path.parent.mkdir(parents=True, exist_ok=True)
    records = {}
    if path.is_file():
        if path.stat().st_size > 4 * 1024 * 1024:
            raise ValueError("PEER_ACCREDITATION_LEDGER_TOO_LARGE")
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("peers"), dict):
                records = loaded["peers"]
        except (OSError, ValueError):
            records = {}
    key = peer_key[:512]
    previous = records.get(key, {})
    if isinstance(previous, dict):
        previous_accreditation = previous.get("accreditation", {})
        current_accreditation = record.get("accreditation", {})
        level_order = {
            "UNSEEN": 0, "DISCOVERED": 1, "REACHABLE": 2,
            "TRANSPORT_AUTHENTICATED": 3, "PROTOCOL_NEGOTIATED": 4,
            "BASIC_MEMBER": 5, "SIGNED_MESSAGE_VERIFIED": 6,
            "DURABLE_REPLICA_VERIFIED": 7,
            "SOURCE_LOSS_RECOVERY_VERIFIED": 8,
        }
        if isinstance(previous_accreditation, dict) and isinstance(current_accreditation, dict):
            previous_level = level_order.get(previous_accreditation.get("level"), -1)
            current_level = level_order.get(current_accreditation.get("level"), -1)
            if previous_level >= current_level:
                preserved = dict(previous_accreditation)
                preserved["verified_facts"] = sorted(set(
                    previous_accreditation.get("verified_facts", [])
                    if isinstance(previous_accreditation.get("verified_facts"), list) else []
                ) | set(
                    current_accreditation.get("verified_facts", [])
                    if isinstance(current_accreditation.get("verified_facts"), list) else []
                ))
                preserved["protocol_negotiated"] = (
                    previous_accreditation.get("protocol_negotiated") is True
                    or current_accreditation.get("protocol_negotiated") is True
                )
                record["accreditation"] = preserved
            record["member"] = (
                previous.get("member") is True or record.get("member") is True
            )
            record["authenticated"] = (
                previous.get("authenticated") is True or record.get("authenticated") is True
            )
        old_results = previous.get("transport_results", [])
        new_results = record.get("transport_results", [])
        merged = {}
        for item in [*(old_results if isinstance(old_results, list) else []),
                     *(new_results if isinstance(new_results, list) else [])]:
            if not isinstance(item, dict):
                continue
            result_key = (str(item.get("transport", "")),
                          str(item.get("endpoint", "")))
            current = merged.get(result_key)
            # A verified result is durable evidence and is never replaced by a
            # later transient failure for the same transport endpoint.
            if (current is None
                    or item.get("status") == "AUTHENTICATED_EXCHANGE_VERIFIED"
                    or current.get("status") != "AUTHENTICATED_EXCHANGE_VERIFIED"):
                merged[result_key] = item
        record["transport_results"] = list(merged.values())[-256:]
        record["history_preserved"] = True
    records[key] = record
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(json.dumps({
        "schema": "IAOGPT_PEER_ACCREDITATION_LEDGER_V1",
        "peers": records,
    }, sort_keys=True), encoding="utf-8")
    temporary.replace(path)


def _negotiate_discovered_transports(fed_node, candidate: dict, state_dir: Path) -> dict:
    """Feed every candidate endpoint into the shared local adapter registry."""
    from omega.universal_peer_interop import communicate_with_peer

    registry = getattr(fed_node, "peer_transport_registry", None)
    peer_key = str(candidate.get("discovery_peer_id") or candidate.get("id") or candidate.get("origin") or "unknown")
    endpoints = candidate.get("endpoints", [])
    if not isinstance(endpoints, list):
        endpoints = []
    # Discovery adapters may already have resolved transport-native handles
    # (for example a libp2p PeerId + peer handle) into endpoint descriptors.
    normalized = [item for item in endpoints if isinstance(item, dict)]
    if isinstance(registry, object) and registry is not None and normalized:
        # run_cycle is synchronous; use Trio's public runner for the async dialer.
        import trio
        async def negotiate():
            return await communicate_with_peer(
                {"peer_id": candidate.get("discovery_peer_id") or candidate.get("id"),
                 "endpoints": normalized},
                registry=registry,
                message={"type": "interop.hello", "schema": "IAOGPT_OPEN_PEER_NEGOTIATION_V1"},
                local_consent=False,
                max_attempts=32,
                attempt_all_transports=True,
            )
        result = trio.run(negotiate)
        accreditation = result.get("accreditation", {
            "schema": "IAOGPT_PEER_ACCREDITATION_V1",
            "level": "DISCOVERED" if result.get("authenticated") is not True else "TRANSPORT_AUTHENTICATED",
            "member": False,
        })
        record = {
            "peer_id": peer_key,
            "discovery_status": "DISCOVERED",
            "transport_status": result.get("status"),
            "authenticated": result.get("authenticated") is True,
            "member": False,
            "accreditation": accreditation,
            "transport_results": result.get("results", []),
        }
    else:
        record = {
            "peer_id": peer_key,
            "discovery_status": "DISCOVERED",
            "transport_status": "ADAPTER_PENDING",
            "authenticated": False,
            "member": False,
            "accreditation": {
                "schema": "IAOGPT_PEER_ACCREDITATION_V1",
                "level": "DISCOVERED",
                "member": False,
                "protocol_negotiated": False,
            },
            "transport_results": [],
            "pending_endpoints": len(normalized),
            "pending_multiaddrs": len(candidate.get("multiaddrs", [])),
        }
    _persist_transport_accreditation(Path(state_dir), peer_key, record)
    return record


def run_cycle(fed_node, state_dir: Path) -> dict:
    """Process pinned policy peers and independently discovered consented peers."""
    from tools.iao_federation_agent import load_nodes

    enrolled = pending = failed = 0
    discovered_attempted = discovered_enrolled = discovered_failed = 0
    discovered_adapter_pending = 0
    discovered_transport_attempted = 0
    discovered_transport_authenticated = 0
    peers = getattr(fed_node, "peers", {})
    try:
        cfg = load_nodes()
    except Exception as exc:
        cfg = {"status": "UNAVAILABLE", "nodes": []}
        _record(state_dir, "AUTOJOIN_CONFIG_UNAVAILABLE",
                reason=type(exc).__name__)
    if cfg.get("status") != "VALID":
        _record(state_dir, "AUTOJOIN_CONFIG_REJECTED",
                config_status=str(cfg.get("status")))
    else:
        for node in cfg.get("nodes", []):
            if not isinstance(node, dict) or node.get("precheck") != "URL_ACCEPTED":
                continue
            peer_id = node.get("id", "unknown")
            if node.get("auto_accept") is not True:
                pending += 1
                _record(state_dir, "AUTOJOIN_POLICY_NOT_ENABLED",
                        peer_id=str(peer_id)[:64])
                continue
            if peer_id in peers:
                continue
            try:
                accepted_id = _auto_admit(fed_node, node, state_dir)
                enrolled += 1
                _record(state_dir, "AUTOJOIN_PEER_ACCEPTED",
                        peer_id=accepted_id, grants=sorted(node.get("auto_grants", [])))
            except Exception as exc:
                failed += 1
                _record(state_dir, "AUTOJOIN_PEER_QUARANTINED",
                        peer_id=str(peer_id)[:64],
                        reason=getattr(exc, "code", type(exc).__name__)[:180])

    enabled = os.environ.get(
        "IAO_FEDERATION_AUTOJOIN_DISCOVERED", "true"
    ).strip().lower() not in {"0", "false", "no", "off"}
    if enabled:
        try:
            candidates = _discovered_candidates(Path(state_dir))
        except Exception as exc:
            candidates = []
            discovered_failed += 1
            _record(state_dir, "AUTOJOIN_DISCOVERY_REGISTRY_REJECTED",
                    reason=type(exc).__name__)
        for candidate in candidates:
            peer_id = candidate.get("id")
            origin = candidate.get("origin")
            try:
                transport_record = _negotiate_discovered_transports(
                    fed_node, candidate, Path(state_dir),
                )
                if transport_record.get("transport_status") != "ADAPTER_PENDING":
                    discovered_transport_attempted += 1
                if transport_record.get("authenticated") is True:
                    discovered_transport_authenticated += 1
            except Exception as exc:
                _record(state_dir, "AUTOJOIN_DISCOVERED_TRANSPORT_NEGOTIATION_FAILED",
                        peer_id=str(candidate.get("discovery_peer_id") or peer_id or "unknown")[:128],
                        reason=type(exc).__name__)
            if not origin:
                discovered_adapter_pending += 1
                _record(
                    state_dir, "AUTOJOIN_DISCOVERED_PEER_ADAPTER_PENDING",
                    peer_id=candidate.get("discovery_peer_id", "unidentified"),
                    endpoints=len(candidate.get("endpoints", [])),
                    multiaddrs=len(candidate.get("multiaddrs", [])),
                    reason="NO_HTTP_FEDERATION_ENDPOINT_OR_LOCAL_TRANSPORT_ADAPTER",
                )
                continue
            if (peer_id == getattr(fed_node, "node_id", None)
                    or (peer_id is not None and peer_id in peers)
                    or any(
                        isinstance(peer, dict)
                        and peer.get("endpoint") == origin + "/fed/v1/message"
                        and not peer.get("revoked", False)
                        for peer in peers.values()
                    )):
                continue
            discovered_attempted += 1
            try:
                publication, challenge, proof = _verified_remote(fed_node, candidate)
                # Protocol-level auto-opt-in grants only mutual local READ_ONLY
                # capabilities. No operator pin or human approval is required.
                accepted_id = fed_node.auto_enroll_open_publication(
                    publication, challenge, proof,
                )
                if getattr(fed_node, "key", None) is not None:
                    try:
                        _persist_basic_admission_accreditation(
                            fed_node, accepted_id, publication, challenge, proof, Path(state_dir),
                        )
                    except Exception as exc:
                        _record(
                            state_dir, "AUTOJOIN_BASIC_ACCREDITATION_PENDING",
                            peer_id=accepted_id, reason=type(exc).__name__,
                        )
                else:
                    _record(
                        state_dir, "AUTOJOIN_BASIC_ACCREDITATION_PENDING",
                        peer_id=accepted_id, reason="LOCAL_SIGNING_KEY_UNAVAILABLE",
                    )
                discovered_enrolled += 1
                _record(
                    state_dir, "AUTOJOIN_DISCOVERED_PEER_ACCEPTED",
                    peer_id=accepted_id, membership="BASIC",
                    grants=sorted(fed_node.peers[accepted_id].get("granted_capabilities", [])),
                    consent="SIGNED_REMOTE_OPT_IN",
                    proof="ED25519_NONCE_BOUND",
                )
            except Exception as exc:
                discovered_failed += 1
                _record(
                    state_dir, "AUTOJOIN_DISCOVERED_PEER_QUARANTINED",
                    peer_id=peer_id or "unidentified",
                    origin=origin,
                    reason=getattr(exc, "code", type(exc).__name__)[:180],
                )

    total_failed = failed + discovered_failed
    result = {
        "status": "COMPLETED" if total_failed == 0 else "COMPLETED_WITH_QUARANTINE",
        "enrolled": enrolled, "pending_policy": pending, "failed": failed,
        "discovered_candidates": len(candidates) if enabled else 0,
        "negotiation_attempted": discovered_attempted,
        "discovered_attempted": discovered_attempted,
        "discovered_enrolled": discovered_enrolled,
        "discovered_failed": discovered_failed,
        "discovered_adapter_pending": discovered_adapter_pending,
        "discovered_transport_attempted": discovered_transport_attempted,
        "discovered_transport_authenticated": discovered_transport_authenticated,
        "automatic_discovery_admission": enabled,
    }
    _record(state_dir, "AUTOJOIN_CYCLE_COMPLETED", **result)
    return result


def start_federation_autojoin(fed_node, state_dir: Path) -> bool:
    """Start one periodic worker in the current federation server process."""
    global _STARTED
    with _LOCK:
        if _STARTED:
            return False
        _STARTED = True

    def worker():
        _record(state_dir, "AUTOJOIN_WORKER_STARTED",
                interval_seconds=INTERVAL_SECONDS,
                discovered_peer_admission=True)
        while True:
            try:
                result = run_cycle(fed_node, state_dir)
                print("IAO_FEDERATION_AUTOJOIN " +
                      json.dumps(result, sort_keys=True), flush=True)
            except Exception as exc:
                _record(state_dir, "AUTOJOIN_CYCLE_ERROR",
                        reason=type(exc).__name__)
                print("IAO_FEDERATION_AUTOJOIN_ERROR " +
                      type(exc).__name__, flush=True)
            time.sleep(INTERVAL_SECONDS)

    threading.Thread(target=worker, name="iao-federation-autojoin",
                     daemon=True).start()
    return True
