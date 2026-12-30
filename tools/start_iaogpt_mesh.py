#!/usr/bin/env python3
"""Explicit-consent, operator-configured first-contact launcher for IAOGPT Genesis Mesh.

Genesis Solo can be initialized offline. Network startup requires explicit local
operator consent. First-contact routes are optional, replaceable hints only;
they do not establish trust, membership, or remote capability grants.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import MutableMapping

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"


def configure_first_contact_environment(
    environ: MutableMapping[str, str] | None = None,
) -> dict[str, object]:
    """Never infer local consent from launching this script."""
    target = os.environ if environ is None else environ
    target.setdefault("IAO_LIBP2P_FEDERATION_CONSENT", "0")
    target.setdefault("IAO_LIBP2P_AUTO_ADMIT_BASIC", "0")
    target.setdefault("IAO_LIBP2P_CONSENT", "0")
    target.setdefault("IAO_STATE_DIR", str(Path.home() / ".iao"))
    enabled = {"1", "true", "yes", "on"}
    basic = target.get("IAO_LIBP2P_FEDERATION_CONSENT", "").strip().lower() in enabled
    replication = target.get("IAO_LIBP2P_CONSENT", "").strip().lower() in enabled
    return {
        "local_federation_consent": basic,
        "replication_consent": replication,
        "remote_consent_assumed": False,
        "remote_code_execution": False,
        "central_coordinator": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", default=os.environ.get(
        "IAO_STATE_DIR", str(Path.home() / ".iao"),
    ))
    parser.add_argument("--port", type=int, default=int(os.environ.get("IAO_LIBP2P_PORT", "4001")))
    parser.add_argument("--websocket-port", type=int, default=int(
        os.environ.get("IAO_LIBP2P_WEBSOCKET_PORT", "4002"),
    ))
    parser.add_argument(
        "--genesis-only", action="store_true",
        help="initialize/verify local Genesis Solo state without starting networking",
    )
    parser.add_argument(
        "--consent", action="store_true",
        help="explicitly authorize this local node for BASIC bilateral federation admission",
    )
    parser.add_argument(
        "--bootstrap-peer", action="append", default=[], metavar="MULTIADDR",
        help="optional operator-supplied first-contact route; repeat for alternatives",
    )
    parser.add_argument(
        "--replication-consent", action="store_true",
        help="separately authorize encrypted federation event replication",
    )
    parser.add_argument(
        "--memory-sync-consent", action="store_true",
        help="separately authorize federated memory synchronization",
    )
    parser.add_argument(
        "--storage-quota-bytes", type=int, default=0,
        help="separately authorize encrypted shard storage up to this byte quota",
    )
    args = parser.parse_args()

    if args.genesis_only and (
        args.consent or args.replication_consent or args.memory_sync_consent
        or args.storage_quota_bytes or args.bootstrap_peer
    ):
        parser.error("--genesis-only cannot be combined with network routes or network consent")
    if not args.genesis_only and not args.consent:
        parser.error("network startup requires explicit --consent; use --genesis-only for offline setup")
    if args.replication_consent and not args.consent:
        parser.error("--replication-consent requires --consent")
    if args.memory_sync_consent and not args.replication_consent:
        parser.error("--memory-sync-consent requires --replication-consent")
    if args.storage_quota_bytes and not args.replication_consent:
        parser.error("--storage-quota-bytes requires --replication-consent")

    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))

    state_dir = Path(args.state_dir).expanduser()
    try:
        state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name != "nt":
            os.chmod(state_dir, 0o700)
    except OSError as error:
        print(f"IAOGPT Genesis Mesh startup blocked: state directory is not writable: {error}", file=sys.stderr)
        return 3

    os.environ["IAO_STATE_DIR"] = str(state_dir.resolve())
    os.environ["OMEGA_STATE_DIR"] = os.environ["IAO_STATE_DIR"]
    os.environ["IAO_LIBP2P_PORT"] = str(args.port)
    os.environ["IAO_LIBP2P_WEBSOCKET_PORT"] = str(args.websocket_port)

    from omega.genesis_mesh import initialize_genesis
    record = initialize_genesis(
        state_dir, identity_key_path=state_dir / "federation-node-ed25519.key",
    )
    if args.genesis_only:
        print(json.dumps({
            "schema": "IAOGPT_GENESIS_SOLO_STARTUP_V1",
            "status": "AUTONOMOUS_READY",
            "peer_count": record["body"]["peer_count"],
            "network_started": False,
            "genesis_id": record["genesis_id"],
            "identity_fingerprint": record["body"]["identity_fingerprint"],
        }, sort_keys=True, indent=2))
        return 0

    from tools.iao_peer_runtime import configure_bootstrap_peers, configure_runtime_consents
    try:
        configure_bootstrap_peers(os.environ, args.bootstrap_peer)
        configure_runtime_consents(
            os.environ,
            basic_consent=args.consent,
            replication_consent=args.replication_consent,
            memory_sync_consent=args.memory_sync_consent,
            storage_quota_bytes=args.storage_quota_bytes,
        )
    except ValueError as error:
        parser.error(str(error))

    import importlib
    daemon = importlib.import_module("iao_libp2p_federation_node")
    return int(daemon.main())


if __name__ == "__main__":
    raise SystemExit(main())
