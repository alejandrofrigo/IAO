"""Controlled automatic enrollment of locally authorized federation peers."""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


from omega.federation_transport import fetch_public_json

INTERVAL_SECONDS = 300
MAX_CONTRACT_BYTES = 65536
_LOCK = threading.Lock()
_THREAD: threading.Thread | None = None
_STOP_EVENT: threading.Event | None = None


def _record(state_dir: Path, event: str, **details: object) -> None:
    path = state_dir / "federation-autojoin.jsonl"
    entry = {
        "time": datetime.now(timezone.utc).isoformat(),
        "event": event,
        **details,
    }
    state_dir.mkdir(parents=True, exist_ok=True)
    with _LOCK:
        fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        try:
            os.write(fd, (json.dumps(entry, sort_keys=True) + "\n").encode())
        finally:
            os.close(fd)


def _origin(node: dict) -> str:
    """Accept only an HTTPS origin from the authorized node configuration."""
    candidates = ("origin", "base_url", "url", "endpoint")
    raw = next(
        (node.get(k) for k in candidates if isinstance(node.get(k), str)),
        None,
    )
    if not raw:
        raise ValueError("NODE_ORIGIN_MISSING")

    u = urlsplit(raw.strip())
    if (
        u.scheme != "https"
        or not u.hostname
        or u.username
        or u.password
        or (u.port is not None and u.port != 443)
        or u.query
        or u.fragment
    ):
        raise ValueError("NODE_ORIGIN_INVALID")

    return f"https://{u.netloc}"


def _get_contract(origin: str) -> dict:
    """Fetch a peer contract using pinned public HTTPS and strict response limits."""
    url = origin + "/fed/v1/contract"
    # This transport pins globally-routable DNS answers, validates TLS against
    # the original hostname, rejects redirects/proxies, and bounds JSON bytes.
    result = fetch_public_json(
        url, timeout=12.0, max_bytes=MAX_CONTRACT_BYTES
    )
    if not isinstance(result, dict):
        raise ValueError("CONTRACT_NOT_OBJECT")
    return result


def _verified(node: dict, verify_node) -> tuple[bool, str]:
    result = verify_node(node)
    if not isinstance(result, dict):
        return False, "IDENTITY_RESULT_INVALID"

    status_values = {
        value for value in result.values()
        if isinstance(value, str)
    }
    if "IDENTITY_VERIFIED" not in status_values:
        return False, "IDENTITY_NOT_VERIFIED"

    actual_id = (
        result.get("actual_id")
        or result.get("actual_node_id")
        or result.get("peer_id")
    )
    expected_id = (
        node.get("node_id")
        or node.get("peer_id")
        or node.get("id")
    )
    if not isinstance(actual_id, str) or actual_id != expected_id:
        return False, "IDENTITY_ID_MISMATCH"

    return True, actual_id


def run_cycle(fed_node, state_dir: Path) -> dict:
    """Enroll authorized peers; never grant inbound capabilities automatically."""
    from tools.iao_federation_agent import load_nodes, verify_node

    cfg = load_nodes()
    if cfg.get("status") != "VALID":
        _record(state_dir, "AUTOJOIN_CONFIG_REJECTED",
                config_status=str(cfg.get("status")))
        return {"status": "CONFIG_REJECTED", "enrolled": 0}

    enrolled = 0
    skipped = 0
    failed = 0

    for node in cfg.get("nodes", []):
        try:
            if not isinstance(node, dict) or node.get("authorized") is not True:
                skipped += 1
                continue

            ok, identity = _verified(node, verify_node)
            if not ok:
                failed += 1
                _record(state_dir, "AUTOJOIN_IDENTITY_REJECTED",
                        reason=identity)
                continue

            origin = _origin(node)
            contract = _get_contract(origin)

            if contract.get("peer_id") != identity:
                raise ValueError("CONTRACT_IDENTITY_MISMATCH")

            # Endpoint is supplied locally; it is not trusted from the peer.
            contract["endpoint"] = origin + "/fed/v1/message"

            # Reuse the node's own strict contract validator.
            # This checks key/id binding, lease, rate and locally served capabilities.
            fed_node._validate_peer_contract(contract)

            existing = fed_node.peers.get(identity)
            if existing is not None:
                # Do not overwrite existing trust grants or silently rotate keys.
                existing_key = existing.get("pubkey")
                if existing_key != contract.get("pubkey"):
                    raise ValueError("ENROLLED_PEER_KEY_CHANGED")
                skipped += 1
                _record(state_dir, "AUTOJOIN_ALREADY_ENROLLED",
                        peer_id=identity)
                continue

            # No inbound permissions are granted by automatic enrollment.
            fed_node.enroll(contract, granted_capabilities=[])

            # Confirm persistence in the live node after enrollment.
            if identity not in fed_node.peers:
                raise RuntimeError("ENROLLMENT_NOT_PRESENT_IN_MEMORY")

            enrolled += 1
            _record(state_dir, "AUTOJOIN_ENROLLED",
                    peer_id=identity,
                    advertised_capabilities=contract["capabilities"],
                    granted_inbound_capabilities=[])

        except Exception as exc:
            failed += 1
            _record(
                state_dir,
                "AUTOJOIN_FAILED",
                peer_id=str(
                    node.get("node_id", node.get("peer_id", "unknown"))
                    if isinstance(node, dict) else "invalid"
                ),
                reason=str(exc)[:180],
            )

    result = {
        "status": "CYCLE_COMPLETED",
        "enrolled": enrolled,
        "already_enrolled_or_skipped": skipped,
        "failed": failed,
    }
    _record(state_dir, "AUTOJOIN_CYCLE_COMPLETED", **result)
    return result


def start_federation_autojoin(fed_node, state_dir: Path) -> bool:
    """Start one stoppable federation enrollment worker in this server process."""
    global _THREAD, _STOP_EVENT
    with _LOCK:
        if _THREAD is not None and _THREAD.is_alive():
            return False
        stop_event = threading.Event()
        _STOP_EVENT = stop_event

        def worker():
            _record(state_dir, "AUTOJOIN_WORKER_STARTED",
                    interval_seconds=INTERVAL_SECONDS)
            try:
                while not stop_event.is_set():
                    try:
                        result = run_cycle(fed_node, state_dir)
                        print("IAO_FEDERATION_AUTOJOIN " +
                              json.dumps(result, sort_keys=True), flush=True)
                    except Exception as exc:
                        _record(state_dir, "AUTOJOIN_CYCLE_ERROR",
                                error_type=type(exc).__name__)
                        print("IAO_FEDERATION_AUTOJOIN_ERROR " +
                              type(exc).__name__, flush=True)
                    if stop_event.wait(INTERVAL_SECONDS):
                        break
            finally:
                _record(state_dir, "AUTOJOIN_WORKER_STOPPED")

        _THREAD = threading.Thread(
            target=worker,
            name="iao-federation-autojoin",
            daemon=True,
        )
        _THREAD.start()
        return True


def stop_federation_autojoin(timeout: float = 10.0) -> bool:
    """Request graceful autojoin shutdown and wait for a bounded duration."""
    global _THREAD, _STOP_EVENT
    try:
        bounded_timeout = max(0.0, min(30.0, float(timeout)))
    except (TypeError, ValueError):
        bounded_timeout = 10.0
    with _LOCK:
        thread = _THREAD
        event = _STOP_EVENT
        if thread is None:
            return True
        if event is not None:
            event.set()
    if thread is not threading.current_thread():
        thread.join(timeout=bounded_timeout)
    stopped = not thread.is_alive()
    if stopped:
        with _LOCK:
            if _THREAD is thread:
                _THREAD = None
                _STOP_EVENT = None
    return stopped
