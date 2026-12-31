#!/usr/bin/env python3
"""One-command first-contact launcher for the autonomous IAOGPT P2P mesh.

This launcher starts the persistent libp2p federation daemon on the machine
where it is invoked. It does not turn CI runners, GitHub, or a bootstrap peer
into a coordinator. Public bootstrap peers are replaceable first-contact
routes only; identity, trust, admission, and capabilities remain bilateral.
"""
from __future__ import annotations

import importlib
import os
import sys
from pathlib import Path
from typing import MutableMapping


ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"


def configure_first_contact_environment(
    environ: MutableMapping[str, str] | None = None,
) -> dict[str, str]:
    """Enable only local BASIC membership consent unless explicitly denied.

    This is consent for the local process only. It cannot grant consent for
    remote peers, enable remote storage, or bypass signed bilateral admission.
    An explicit IAO_LIBP2P_CONSENT=false remains authoritative.
    """
    target = os.environ if environ is None else environ
    target.setdefault("IAO_LIBP2P_FEDERATION_CONSENT", "1")
    target.setdefault("IAO_LIBP2P_AUTO_ADMIT_BASIC", "1")
    target.setdefault("IAO_LIBP2P_CONSENT", "0")
    target.setdefault("IAO_STATE_DIR", str(Path.home() / ".iao"))
    local_values = {
        target.get("IAO_LIBP2P_FEDERATION_CONSENT", ""),
        target.get("IAO_LIBP2P_CONSENT", ""),
    }
    return {
        "local_federation_consent": any(
            value.strip().lower() in {"1", "true", "yes", "on"}
            for value in local_values
        ),
        "remote_consent_assumed": False,
        "remote_code_execution": False,
        "central_coordinator": False,
    }


def main() -> int:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))

    policy = configure_first_contact_environment()
    state_dir = Path(os.environ["IAO_STATE_DIR"]).expanduser()
    try:
        state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name != "nt":
            os.chmod(state_dir, 0o700)
    except OSError as error:
        print(f"IAOGPT mesh startup blocked: state directory is not writable: {error}", file=sys.stderr)
        return 3

    if not policy["local_federation_consent"]:
        print(
            "IAOGPT mesh startup disabled: local federation consent was explicitly denied.",
            file=sys.stderr,
        )
        return 2

    # Create signed Genesis Solo state locally before loading the network daemon.
    from omega.genesis_mesh import initialize_genesis
    initialize_genesis(state_dir, identity_key_path=state_dir / "federation-node-ed25519.key")

    # Import only after the local first-contact policy is established because
    # the daemon reads its environment-backed policy at module import time.
    daemon = importlib.import_module("iao_libp2p_federation_node")
    return int(daemon.main())


if __name__ == "__main__":
    raise SystemExit(main())
