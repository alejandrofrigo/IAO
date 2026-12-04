"""Discover configured peers and require explicit acceptance on both nodes."""

from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


INTERVAL_SECONDS = 300
MAX_CONTRACT_BYTES = 65536
_LOCK = threading.Lock()
_STARTED = False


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
    url = origin + "/fed/v1/contract"
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": "IAO-Federation/1"},
        method="GET",
    )
    # Default TLS certificate and hostname verification remain enabled.
    with urllib.request.urlopen(req, timeout=12) as response:
        if response.status != 200:
            raise ValueError("CONTRACT_HTTP_STATUS")
        raw = response.read(MAX_CONTRACT_BYTES + 1)

    if len(raw) > MAX_CONTRACT_BYTES:
        raise ValueError("CONTRACT_TOO_LARGE")

    result = json.loads(raw.decode("utf-8"))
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
    """Discover configured candidates but never enroll without both local operators.

    The bilateral enrollment CLI performs one local acceptance per host. A
    discovery worker cannot infer the remote operator's approval from a URL,
    a local allowlist, or proof that a remote key is reachable.
    """
    from tools.iao_federation_agent import load_nodes

    cfg = load_nodes()
    if cfg.get("status") != "VALID":
        _record(state_dir, "AUTOJOIN_CONFIG_REJECTED",
                config_status=str(cfg.get("status")))
        return {"status": "CONFIG_REJECTED", "enrolled": 0, "pending_acceptance": 0}

    pending = 0
    for node in cfg.get("nodes", []):
        if not isinstance(node, dict) or node.get("precheck") != "URL_ACCEPTED":
            continue
        pending += 1
        peer_id = node.get("node_id", node.get("peer_id", node.get("id", "unknown")))
        _record(
            state_dir, "AUTOJOIN_MANUAL_ACCEPTANCE_REQUIRED",
            peer_id=str(peer_id)[:64],
            reason="BILATERAL_OPERATOR_ACCEPTANCE_REQUIRED",
        )

    result = {
        "status": "MANUAL_ACCEPTANCE_REQUIRED" if pending else "NO_AUTHORIZED_CANDIDATES",
        "enrolled": 0,
        "pending_acceptance": pending,
        "failed": 0,
    }
    _record(state_dir, "AUTOJOIN_CYCLE_COMPLETED", **result)
    return result


def start_federation_autojoin(fed_node, state_dir: Path) -> bool:
    """Start one background worker in the existing server process."""
    global _STARTED
    with _LOCK:
        if _STARTED:
            return False
        _STARTED = True

    def worker():
        _record(state_dir, "AUTOJOIN_WORKER_STARTED",
                interval_seconds=INTERVAL_SECONDS)
        while True:
            try:
                result = run_cycle(fed_node, state_dir)
                print("IAO_FEDERATION_AUTOJOIN " +
                      json.dumps(result, sort_keys=True), flush=True)
            except Exception as exc:
                _record(state_dir, "AUTOJOIN_CYCLE_ERROR",
                        reason=str(exc)[:180])
                print("IAO_FEDERATION_AUTOJOIN_ERROR " +
                      type(exc).__name__, flush=True)
            time.sleep(INTERVAL_SECONDS)

    thread = threading.Thread(
        target=worker,
        name="iao-federation-autojoin",
        daemon=True,
    )
    thread.start()
    return True
