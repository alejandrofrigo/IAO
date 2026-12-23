"""Opt-in ECC federation sidecar; run only on an ECC operator-controlled host.

The listener binds to loopback and expects a separately managed HTTPS/Tor
terminator. Peer admission is policy-driven: only pinned candidates with local
auto_accept enabled, remote signed consent, and fresh proof of possession are admitted.
"""
from __future__ import annotations

import json
import os
import signal
import threading
from pathlib import Path
from urllib.parse import urlsplit

from omega.ecc_federation_adapter import build_repository_node
from omega.federation import FedServer
from omega.federation_identity import load_or_create_key
from omega.store import Store
from omega.tools.registry import ToolRegistry


def _csv(name: str) -> list[str]:
    return [item.strip() for item in os.environ.get(name, "").split(",") if item.strip()]


def main() -> int:
    if os.environ.get("IAO_ECC_FEDERATION_CONSENT", "").strip().lower() != "true":
        raise SystemExit("BLOCKED_OPERATOR_CONSENT_REQUIRED")
    root_value = os.environ.get("ECC_REPOSITORY_ROOT", "").strip()
    origin = os.environ.get("IAO_ECC_FEDERATION_PUBLIC_ORIGIN", "").strip().rstrip("/")
    audit_key = os.environ.get("AUDIT_HMAC_KEY", "").encode("utf-8")
    if not root_value or not origin or len(audit_key) < 32:
        raise SystemExit("BLOCKED_ECC_ROOT_PUBLIC_ORIGIN_OR_AUDIT_KEY")
    parsed = urlsplit(origin)
    if (parsed.scheme != "https" or not parsed.hostname
            or parsed.username or parsed.password
            or parsed.port not in (None, 443)
            or parsed.path or parsed.query or parsed.fragment):
        raise SystemExit("BLOCKED_INVALID_PUBLIC_ORIGIN")

    root = Path(root_value)
    if root.is_symlink() or not root.is_dir():
        raise SystemExit("BLOCKED_ECC_REPOSITORY_ROOT_INVALID")
    state = Path(os.environ.get("IAO_ECC_STATE_DIR", "/var/lib/ecc-iao"))
    if state.is_symlink():
        raise SystemExit("BLOCKED_STATE_DIRECTORY_SYMLINK")
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(state, 0o700)

    try:
        port = int(os.environ.get("IAO_ECC_FEDERATION_PORT", "8765"))
    except ValueError:
        raise SystemExit("BLOCKED_INVALID_LISTENER_PORT") from None
    if not 1024 <= port <= 65535:
        raise SystemExit("BLOCKED_INVALID_LISTENER_PORT")

    store = Store(state / "federation.db", audit_key=audit_key)
    key = load_or_create_key(state / "federation-node-ed25519.key")
    node = build_repository_node(
        store, ToolRegistry(), root, namespace="ecc",
        export_agents=_csv("IAO_ECC_EXPORT_AGENTS"),
        export_skills=_csv("IAO_ECC_EXPORT_SKILLS"),
        export_providers=_csv("IAO_ECC_EXPORT_PROVIDERS"),
        key=key, peer_store_path=state / "peers.json",
    )
    store.audit(
        "system", "ECC_FEDERATION_SIDECAR_READY", node.node_id,
        capabilities=sorted(node.served),
        exported_agent_allowlist_entries=len(_csv("IAO_ECC_EXPORT_AGENTS")),
        exported_skill_allowlist_entries=len(_csv("IAO_ECC_EXPORT_SKILLS")),
        exported_provider_allowlist_entries=len(_csv("IAO_ECC_EXPORT_PROVIDERS")),
    )
    publication = node.identity_publication(
        origin + "/fed/v1/message",
        capabilities=sorted(node.served),
        lease_seconds=3600,
        consent=True,
    )
    server = FedServer(node, host="127.0.0.1", port=port)
    server.set_publication(publication)
    server.start()
    from omega.federation_autojoin import start_federation_autojoin
    start_federation_autojoin(node, state)
    from omega.external_network import start_external_network
    start_external_network(state / "external-network", fed_node=node)

    stop = threading.Event()
    def request_stop(*_args: object) -> None:
        stop.set()
    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    print(json.dumps({
        "event": "ecc_federation_sidecar_listening",
        "node_id": node.node_id,
        "bind": "127.0.0.1",
        "port": server.port,
        "publication": origin + "/.well-known/iao-federation.json",
        "peer_enrollment": "policy_driven_auto_accept",
        "export_agent_allowlist_entries": len(_csv("IAO_ECC_EXPORT_AGENTS")),
        "export_skill_allowlist_entries": len(_csv("IAO_ECC_EXPORT_SKILLS")),
        "export_provider_allowlist_entries": len(_csv("IAO_ECC_EXPORT_PROVIDERS")),
    }, separators=(",", ":")), flush=True)
    try:
        stop.wait()
    finally:
        server.stop()
        store.audit("system", "ECC_FEDERATION_SIDECAR_STOPPED", node.node_id)
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
