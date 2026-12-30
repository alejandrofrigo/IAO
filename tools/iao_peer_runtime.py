#!/usr/bin/env python3
"""Portable preflight and explicit launcher for an operator-owned IAOGPT peer.

This helper does not install dependencies, create remote infrastructure, or
claim public reachability. Running the peer requires an explicit local
--consent flag and a persistent state directory controlled by the operator.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import socket
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REQUIRED_MODULES = ("trio", "libp2p", "cryptography", "multiaddr")


def _module_available(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError, ModuleNotFoundError):
        return False


def _port_available(port: int, sock_type: int = socket.SOCK_STREAM) -> bool:
    try:
        with socket.socket(socket.AF_INET, sock_type) as listener:
            if sock_type == socket.SOCK_STREAM:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("0.0.0.0", port))
        return True
    except OSError:
        return False


def preflight(
    state_dir: str | Path, port: int, websocket_port: int | None = None,
) -> dict[str, Any]:
    """Check local runtime prerequisites without claiming external reachability."""
    ws_port = port + 1 if websocket_port is None and isinstance(port, int) else websocket_port
    checks: dict[str, Any] = {
        "python": sys.version_info >= (3, 12),
        "dependencies": {name: _module_available(name) for name in REQUIRED_MODULES},
        "state_directory": False,
        "state_write_read": False,
        "listen_port_available": False,
        "quic_udp_port_available": False,
        "websocket_port_available": False,
    }
    state = Path(state_dir).expanduser()
    if state.is_symlink():
        checks["state_error"] = "STATE_DIRECTORY_MUST_NOT_BE_SYMLINK"
    else:
        try:
            state.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(state, 0o700)
            checks["state_directory"] = state.is_dir()
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=state, prefix=".iao-preflight-",
                delete=False,
            ) as handle:
                probe = Path(handle.name)
                handle.write("IAOGPT_PERSISTENCE_PREFLIGHT_V1")
                handle.flush()
                os.fsync(handle.fileno())
            try:
                checks["state_write_read"] = (
                    probe.read_text(encoding="utf-8")
                    == "IAOGPT_PERSISTENCE_PREFLIGHT_V1"
                )
            finally:
                probe.unlink(missing_ok=True)
        except OSError as error:
            checks["state_error"] = type(error).__name__
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        checks["port_error"] = "LISTEN_PORT_INVALID"
    else:
        checks["listen_port_available"] = _port_available(port)
        checks["quic_udp_port_available"] = _port_available(port, socket.SOCK_DGRAM)
    if (isinstance(ws_port, bool) or not isinstance(ws_port, int)
            or not 1024 <= ws_port <= 65535 or ws_port == port):
        checks["websocket_port_error"] = "WEBSOCKET_LISTEN_PORT_INVALID"
    else:
        checks["websocket_port_available"] = _port_available(ws_port)
    dependencies_ok = all(checks["dependencies"].values())
    checks["ready"] = bool(
        checks["python"] and dependencies_ok and checks["state_directory"]
        and checks["state_write_read"] and checks["listen_port_available"]
        and checks["quic_udp_port_available"] and checks["websocket_port_available"]
    )
    return {
        "schema": "IAOGPT_INDEPENDENT_PEER_PREFLIGHT_V1",
        "status": "READY_TO_START" if checks["ready"] else "BLOCKED_LOCAL_PREREQUISITES",
        "state_directory": str(state.resolve()),
        "listen_port": port,
        "quic_udp_port": port,
        "websocket_port": ws_port,
        "checks": checks,
        "public_reachability": "NOT_VERIFIED",
        "federation_membership": "NOT_ESTABLISHED",
        "central_coordinator_required": False,
        "github_runner_is_permanent_runtime": False,
        "consent_policy": "EXPLICIT_LOCAL_OPERATOR_OPT_IN_REQUIRED",
        "remote_code_execution": False,
    }


def initialize_local_genesis(state_dir: str | Path) -> dict[str, Any]:
    """Initialize signed local Genesis Solo state without opening a network."""
    from omega.genesis_mesh import initialize_genesis
    state = Path(state_dir).expanduser()
    return initialize_genesis(state, identity_key_path=state / "federation-node-ed25519.key")


def configure_runtime_consents(environ, *, basic_consent, replication_consent=False, memory_sync_consent=False, storage_quota_bytes=0):
    """BASIC membership never implies replication, memory sync or shard storage."""
    if isinstance(storage_quota_bytes, bool) or not isinstance(storage_quota_bytes, int):
        raise ValueError("STORAGE_QUOTA_MUST_BE_INTEGER")
    if not 0 <= storage_quota_bytes <= (1 << 40):
        raise ValueError("STORAGE_QUOTA_OUT_OF_RANGE")
    if replication_consent and not basic_consent:
        raise ValueError("REPLICATION_REQUIRES_BASIC_CONSENT")
    if memory_sync_consent and not replication_consent:
        raise ValueError("MEMORY_SYNC_REQUIRES_REPLICATION_CONSENT")
    if storage_quota_bytes and not replication_consent:
        raise ValueError("STORAGE_QUOTA_REQUIRES_REPLICATION_CONSENT")
    environ["IAO_LIBP2P_FEDERATION_CONSENT"] = "true" if basic_consent else "false"
    environ["IAO_LIBP2P_AUTO_ADMIT_BASIC"] = "true" if basic_consent else "false"
    environ["IAO_LIBP2P_CONSENT"] = "true" if replication_consent else "false"
    environ["IAO_FEDERATED_MEMORY_SYNC"] = "true" if memory_sync_consent else "false"
    environ["IAO_EDGE_ADMISSION_ENABLED"] = "true" if storage_quota_bytes else "false"
    environ["IAO_EDGE_REPLICATION_ENABLED"] = "true" if storage_quota_bytes else "false"
    environ["IAO_EDGE_STORAGE_OFFER_BYTES"] = str(storage_quota_bytes)
    if storage_quota_bytes:
        environ["IAO_EDGE_STORAGE_QUOTA_BYTES"] = str(storage_quota_bytes)
    return {"basic_consent": basic_consent, "replication_consent": replication_consent,
            "memory_sync_consent": memory_sync_consent, "storage_quota_bytes": storage_quota_bytes}


def configure_runtime_consents(environ, *, basic_consent, replication_consent=False, memory_sync_consent=False, storage_quota_bytes=0):
    """BASIC membership never implies replication, memory sync or shard storage."""
    if isinstance(storage_quota_bytes, bool) or not isinstance(storage_quota_bytes, int):
        raise ValueError("STORAGE_QUOTA_MUST_BE_INTEGER")
    if not 0 <= storage_quota_bytes <= (1 << 40):
        raise ValueError("STORAGE_QUOTA_OUT_OF_RANGE")
    if replication_consent and not basic_consent:
        raise ValueError("REPLICATION_REQUIRES_BASIC_CONSENT")
    if memory_sync_consent and not replication_consent:
        raise ValueError("MEMORY_SYNC_REQUIRES_REPLICATION_CONSENT")
    if storage_quota_bytes and not replication_consent:
        raise ValueError("STORAGE_QUOTA_REQUIRES_REPLICATION_CONSENT")
    environ["IAO_LIBP2P_FEDERATION_CONSENT"] = "true" if basic_consent else "false"
    environ["IAO_LIBP2P_AUTO_ADMIT_BASIC"] = "true" if basic_consent else "false"
    environ["IAO_LIBP2P_CONSENT"] = "true" if replication_consent else "false"
    environ["IAO_FEDERATED_MEMORY_SYNC"] = "true" if memory_sync_consent else "false"
    environ["IAO_EDGE_ADMISSION_ENABLED"] = "true" if storage_quota_bytes else "false"
    environ["IAO_EDGE_REPLICATION_ENABLED"] = "true" if storage_quota_bytes else "false"
    environ["IAO_EDGE_STORAGE_OFFER_BYTES"] = str(storage_quota_bytes)
    if storage_quota_bytes:
        environ["IAO_EDGE_STORAGE_QUOTA_BYTES"] = str(storage_quota_bytes)
    return {"basic_consent": basic_consent, "replication_consent": replication_consent,
            "memory_sync_consent": memory_sync_consent, "storage_quota_bytes": storage_quota_bytes}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--state-dir",
        default=os.environ.get(
            "IAO_STATE_DIR",
            str(Path.home() / ".local" / "share" / "iaogpt"),
        ),
    )
    parser.add_argument("--port", type=int, default=int(os.environ.get("IAO_LIBP2P_PORT", "4001")))
    parser.add_argument(
        "--websocket-port", type=int,
        default=int(os.environ.get("IAO_LIBP2P_WEBSOCKET_PORT", "4002")),
    )
    parser.add_argument(
        "--genesis-only", action="store_true",
        help="create or verify local Genesis Solo state without network access",
    )
    parser.add_argument(
        "--run", action="store_true",
        help="start the persistent peer after a successful local preflight",
    )
    parser.add_argument(
        "--replication-consent", action="store_true",
        help="explicitly enable bilateral encrypted federation replication",
    )
    parser.add_argument(
        "--memory-sync-consent", action="store_true",
        help="separately authorize federated memory-event synchronization",
    )
    parser.add_argument(
        "--storage-quota-bytes", type=int, default=0,
        help="separately authorize local shard storage up to this byte quota",
    )
    parser.add_argument(
        "--replication-consent", action="store_true",
        help="explicitly enable bilateral encrypted federation replication",
    )
    parser.add_argument(
        "--memory-sync-consent", action="store_true",
        help="separately authorize federated memory-event synchronization",
    )
    parser.add_argument(
        "--storage-quota-bytes", type=int, default=0,
        help="separately authorize local shard storage up to this byte quota",
    )
    parser.add_argument(
        "--consent", action="store_true",
        help="explicitly opt this local operator into base bilateral federation admission",
    )
    args = parser.parse_args()
    if args.genesis_only and args.run:
        parser.error("--genesis-only cannot be combined with --run")
    if args.genesis_only and (args.replication_consent or args.memory_sync_consent or args.storage_quota_bytes):
        parser.error("--genesis-only cannot be combined with network capability consent")
    if args.replication_consent and not args.consent:
        parser.error("--replication-consent requires --consent")
    if args.memory_sync_consent and not args.replication_consent:
        parser.error("--memory-sync-consent requires --replication-consent")
    if args.storage_quota_bytes and not args.replication_consent:
        parser.error("--storage-quota-bytes requires --replication-consent")
    if not 0 <= args.storage_quota_bytes <= (1 << 40):
        parser.error("--storage-quota-bytes must be between 0 and 1099511627776")
    if args.genesis_only:
        record = initialize_local_genesis(args.state_dir)
        print(json.dumps({"schema": "IAOGPT_GENESIS_SOLO_STARTUP_V1", "status": "AUTONOMOUS_READY", "peer_count": 0, "network_started": False, "genesis_id": record["genesis_id"], "identity_fingerprint": record["body"]["identity_fingerprint"]}, sort_keys=True, indent=2))
        return 0
    if args.run and not args.consent:
        parser.error("--run requires --consent; no remote peer is enrolled unilaterally")
    report = preflight(args.state_dir, args.port, args.websocket_port)
    print(json.dumps(report, sort_keys=True, indent=2))
    if not report["checks"]["ready"]:
        return 2
    if not args.run:
        return 0
    os.environ["IAO_STATE_DIR"] = str(Path(args.state_dir).expanduser().resolve())
    os.environ["OMEGA_STATE_DIR"] = os.environ["IAO_STATE_DIR"]
    os.environ["IAO_LIBP2P_PORT"] = str(args.port)
    os.environ["IAO_LIBP2P_WEBSOCKET_PORT"] = str(args.websocket_port)
    # BASIC, encrypted replication, memory sync and shard storage are
    # separate local opt-ins; no privileged scope is inferred from --consent.
    configure_runtime_consents(
        os.environ, basic_consent=args.consent,
        replication_consent=args.replication_consent,
        memory_sync_consent=args.memory_sync_consent,
        storage_quota_bytes=args.storage_quota_bytes,
    )
    sys.path.insert(0, str(ROOT / "tools"))
    from iao_libp2p_federation_node import main as run_peer
    return run_peer()


if __name__ == "__main__":
    raise SystemExit(main())
