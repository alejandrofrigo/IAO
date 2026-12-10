"""Outbound-only libp2p Kademlia discovery for IAO.

Discovered peers are inventory records only. This module never executes peer
code, grants capabilities, or enrolls peers into the HTTP federation.
"""
from __future__ import annotations

import json
import os
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BOOTSTRAP = (
    "/dnsaddr/bootstrap.libp2p.io/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
    "/dnsaddr/bootstrap.libp2p.io/p2p/QmQCU2EcMqAqQPR2i9bChDtGNJchTbq5TbXJJ16u19uLTa",
    "/dnsaddr/bootstrap.libp2p.io/p2p/QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb",
    "/dnsaddr/bootstrap.libp2p.io/p2p/QmcZf59bWwK5XFi76CZX8cbJ4BhTzzA3gU1ZjYZcYW3dwt",
    "/ip4/104.131.131.82/tcp/4001/p2p/QmaCpDMGvV2BGHeYERUEnRQAwe3N8SzbUtfsmvsqQLuvuJ",
)
MAX_BOOTSTRAP = 8
MAX_PEERS = 250
CONNECT_TIMEOUT = 8.0
DISCOVERY_TIMEOUT = 30.0


def _secure_identity_file(path: str | Path) -> None:
    """Enforce private permissions without following a symlink."""
    target = Path(path)
    if not hasattr(os, "O_NOFOLLOW"):
        raise RuntimeError("P2P_NOFOLLOW_UNSUPPORTED")
    flags = os.O_RDONLY | os.O_NOFOLLOW
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        raise RuntimeError("P2P_IDENTITY_PATH_REFUSED") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError("P2P_IDENTITY_PATH_REFUSED")
        os.fchmod(fd, 0o600)
        if stat.S_IMODE(os.fstat(fd).st_mode) != 0o600:
            raise RuntimeError("P2P_IDENTITY_PERMISSION_HARDENING_FAILED")
    except OSError as exc:
        raise RuntimeError("P2P_IDENTITY_PERMISSION_HARDENING_FAILED") from exc
    finally:
        os.close(fd)


def _load_or_create_identity(path, create_identity_from_seed, load_identity, save_identity):
    """Create the persistent identity atomically; concurrent starters converge."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() or target.is_symlink():
        _secure_identity_file(target)
        return load_identity(target)

    import secrets

    key_pair = create_identity_from_seed(secrets.token_bytes(32))
    fd, temp_name = tempfile.mkstemp(
        prefix=".peer-identity-", suffix=".tmp", dir=str(target.parent)
    )
    try:
        os.fchmod(fd, 0o600)
        os.close(fd)
        fd = -1
        temp_path = Path(temp_name)
        save_identity(key_pair, temp_path)
        _secure_identity_file(temp_path)
        try:
            # Hard-link creation is atomic and never overwrites an existing key.
            os.link(temp_path, target)
            created = True
        except FileExistsError:
            created = False
        if created:
            _secure_identity_file(target)
            return key_pair
        _secure_identity_file(target)
        return load_identity(target)
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass


def _state_dir() -> Path:
    configured = os.environ.get("IAO_STATE_DIR")
    return Path(configured).expanduser() / "federation" / "libp2p" if configured else ROOT / ".state" / "federation" / "libp2p"


def _validate_bootstrap(values: Any) -> list[str]:
    if not isinstance(values, (list, tuple)):
        return list(DEFAULT_BOOTSTRAP)
    result = []
    for value in values[:MAX_BOOTSTRAP]:
        if (
            isinstance(value, str)
            and value.startswith("/")
            and len(value) <= 512
            and all(32 < ord(char) < 127 for char in value)
            and "/p2p/" in value
            and value not in result
        ):
            result.append(value)
    return result


def gpt_provider_content_id(network_id: str = "iaogpt-mainnet-v1") -> str:
    """Stable DHT rendezvous key; provider records remain untrusted discovery hints."""
    import hashlib
    import re

    if not isinstance(network_id, str) or not re.fullmatch(
        r"[a-z0-9][a-z0-9._-]{2,63}", network_id
    ):
        raise ValueError("P2P_NETWORK_ID_INVALID")
    return hashlib.sha256(
        ("IAOGPT_GPT_PROVIDER_V1:" + network_id).encode("ascii")
    ).hexdigest()


async def find_gpt_providers(
    dht: Any, network_id: str = "iaogpt-mainnet-v1", *, limit: int = 64,
) -> list[dict[str, Any]]:
    """Find advertised GPT-serving peer candidates; never authenticates/admit them."""
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= MAX_PEERS:
        raise ValueError("P2P_PROVIDER_LIMIT_INVALID")
    content_id = gpt_provider_content_id(network_id)
    providers = await dht.find_providers(content_id, count=limit)
    records: dict[str, dict[str, Any]] = {}
    peerstore = dht.host.get_peerstore()
    for provider in providers[:limit]:
        # ProviderStore returns PeerInfo records with their advertised
        # multiaddrs. Prefer those addresses; peerstore may not have been
        # populated yet by a remote GET_PROVIDERS response in every runtime.
        provider_addrs = getattr(provider, "addrs", None)
        if not provider_addrs:
            provider_addrs = peerstore.addrs(provider.peer_id)
        record = _peer_record(provider.peer_id, provider_addrs)
        if record:
            record["source"] = "libp2p_kad_dht_gpt_provider"
            records[record["peer_id"]] = record
    return list(records.values())


def _peer_record(peer_id: Any, addrs: Any) -> dict[str, Any] | None:
    try:
        pretty = peer_id.pretty()
    except Exception:
        return None
    if not isinstance(pretty, str) or not 20 <= len(pretty) <= 120:
        return None
    multiaddrs = []
    if isinstance(addrs, (list, tuple)):
        for addr in addrs[:16]:
            value = str(addr)
            if value.startswith("/") and len(value) <= 512 and all(
                32 < ord(char) < 127 for char in value
            ):
                multiaddrs.append(value)
    if not multiaddrs:
        return None
    return {
        "peer_id": pretty,
        "multiaddrs": sorted(set(multiaddrs)),
        "source": "libp2p_kad_dht",
        "status": "DISCOVERED_UNVERIFIED",
        "granted_capabilities": [],
    }


async def discover_peers(
    bootstrap_addrs: Any = None,
    *,
    timeout: float = DISCOVERY_TIMEOUT,
) -> dict[str, Any]:
    """Discover Kademlia routing-table peers as an outbound-only DHT client."""
    import trio
    from multiaddr import Multiaddr
    from libp2p import new_host
    from libp2p.identity_utils import (
        create_identity_from_seed,
        load_identity,
        save_identity,
    )
    from libp2p.kad_dht.kad_dht import DHTMode, KadDHT
    from libp2p.tools.anyio_service import background_trio_service
    from libp2p.tools.utils import info_from_p2p_addr
    import secrets

    state = _state_dir()
    state.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(state, 0o700)
    except OSError:
        pass
    identity_path = state / "peer-identity.key"
    key_pair = _load_or_create_identity(
        identity_path, create_identity_from_seed, load_identity, save_identity
    )


    addresses = _validate_bootstrap(bootstrap_addrs)
    if not addresses:
        return {"status": "NO_VALID_BOOTSTRAP_PEERS", "peers": []}

    host = new_host(key_pair=key_pair)
    discovered: dict[str, dict[str, Any]] = {}
    connected = 0
    async with host.run(listen_addrs=[]):
        for address in addresses:
            try:
                peer_info = info_from_p2p_addr(Multiaddr(address))
                host.get_peerstore().add_addrs(peer_info.peer_id, peer_info.addrs, 3600)
                with trio.fail_after(CONNECT_TIMEOUT):
                    await host.connect(peer_info)
                connected += 1
            except Exception:
                continue

        if connected:
            dht = KadDHT(host, DHTMode.CLIENT, enable_random_walk=True)
            with trio.fail_after(timeout):
                async with background_trio_service(dht):
                    try:
                        await dht.refresh_routing_table()
                    except Exception:
                        pass
                    for bucket in dht.routing_table.buckets:
                        for peer_id in bucket.peer_ids():
                            if len(discovered) >= MAX_PEERS:
                                break
                            record = _peer_record(
                                peer_id, host.get_peerstore().addrs(peer_id)
                            )
                            if record:
                                discovered[record["peer_id"]] = record
                    await trio.sleep(0.2)

    result = {
        "status": "DISCOVERY_COMPLETED" if connected else "BOOTSTRAP_UNAVAILABLE",
        "mode": "CLIENT",
        "connected_bootstrappers": connected,
        "routing_peers_discovered": len(discovered),
        "peers": list(discovered.values()),
        "enrollment_performed": False,
        "capabilities_granted": [],
        "remote_code_executed": False,
    }
    result["persisted_new_peers"] = persist_discovered_peers(
        result["peers"], state_dir=state
    )
    return result


def persist_discovered_peers(peers: Any, *, state_dir: str | Path | None = None) -> int:
    """Persist unverified DHT peers separately from HTTP federation candidates."""
    state = Path(state_dir) if state_dir is not None else _state_dir()
    state.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(state, 0o700)
    except OSError:
        pass
    path = state / "peers.json"
    if path.is_symlink():
        raise RuntimeError("P2P_REGISTRY_SYMLINK_REFUSED")
    data = {"schema": 1, "peers": {}}
    if path.exists():
        if not path.is_file():
            raise RuntimeError("P2P_REGISTRY_PATH_REFUSED")
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if (not isinstance(loaded, dict) or loaded.get("schema") != 1
                    or not isinstance(loaded.get("peers"), dict)
                    or len(loaded["peers"]) > MAX_PEERS * 4):
                raise ValueError("INVALID_SCHEMA")
            data = loaded
        except Exception as exc:
            raise RuntimeError("P2P_REGISTRY_INVALID_FAIL_CLOSED") from exc
    records = data["peers"]
    added = 0
    now = datetime.now(timezone.utc).isoformat()
    if not isinstance(peers, (list, tuple)):
        return 0
    for item in peers[:MAX_PEERS]:
        if not isinstance(item, dict):
            continue
        peer_id, addrs = item.get("peer_id"), item.get("multiaddrs")
        if (not isinstance(peer_id, str) or not 20 <= len(peer_id) <= 120
                or not isinstance(addrs, list) or not addrs or len(addrs) > 16
                or any(not isinstance(addr, str) or not addr.startswith("/")
                       or len(addr) > 512 or not all(32 < ord(c) < 127 for c in addr)
                       for addr in addrs)):
            continue
        previous = records.get(peer_id, {})
        records[peer_id] = {
            "peer_id": peer_id, "multiaddrs": sorted(set(addrs)),
            "source": "libp2p_kad_dht", "status": "DISCOVERED_UNVERIFIED",
            "granted_capabilities": [],
            "first_seen": previous.get("first_seen", now), "last_seen": now,
        }
        if not previous:
            added += 1
    ordered = sorted(records.values(), key=lambda x: x.get("last_seen", ""), reverse=True)[:MAX_PEERS]
    payload = {"schema": 1, "peers": {x["peer_id"]: x for x in ordered}}
    fd, temporary = tempfile.mkstemp(prefix=".peers-", dir=str(state))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return added

def discover_sync(bootstrap_addrs: Any = None, *, timeout: float = DISCOVERY_TIMEOUT) -> dict[str, Any]:
    """Synchronous entry point for the autonomous coordinator."""
    import trio
    return trio.run(discover_peers, bootstrap_addrs, timeout=timeout)


def save_gpt_provider_candidates(
    records: Any, path: str | Path,
) -> int:
    """Atomically persist bounded, unverified public DHT provider hints."""
    import time
    from omega.libp2p_federation import is_public_dialable_multiaddr

    if not isinstance(records, list):
        raise ValueError("P2P_PROVIDER_CANDIDATES_INVALID")
    clean = []
    seen = set()
    for item in records[:MAX_PEERS]:
        if not isinstance(item, dict):
            continue
        peer_id = item.get("peer_id")
        addresses = item.get("multiaddrs")
        if not isinstance(peer_id, str) or not 20 <= len(peer_id) <= 120:
            continue
        if peer_id in seen or not isinstance(addresses, list):
            continue
        public_addresses = sorted({
            address for address in addresses[:16]
            if isinstance(address, str)
            and is_public_dialable_multiaddr(
                address if "/p2p/" in address else address.rstrip("/") + "/p2p/" + peer_id,
                expected_peer_id=peer_id,
            )
        })
        if not public_addresses:
            continue
        seen.add(peer_id)
        clean.append({
            "peer_id": peer_id,
            "multiaddrs": public_addresses[:8],
            "status": "DISCOVERED_UNVERIFIED",
            "granted_capabilities": [],
        })
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink():
        raise RuntimeError("P2P_PROVIDER_INVENTORY_SYMLINK_REFUSED")
    fd, temporary = tempfile.mkstemp(
        prefix=".gpt-provider-candidates-", suffix=".tmp",
        dir=str(target.parent),
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({
                "schema": "IAOGPT_GPT_PROVIDER_CANDIDATES_V1",
                "generated_at": int(time.time()),
                "peers": clean,
            }, handle, sort_keys=True, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, target)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
    return len(clean)


def load_gpt_provider_candidates(
    path: str | Path, *, max_age_seconds: int = 900,
) -> list[dict[str, Any]]:
    """Load fresh local DHT hints; always preserve unverified/no-capability state."""
    import time
    from omega.libp2p_federation import is_public_dialable_multiaddr

    target = Path(path)
    if target.is_symlink() or not target.is_file():
        return []
    try:
        stat_result = target.stat()
        if not stat.S_ISREG(stat_result.st_mode):
            return []
        payload = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if (not isinstance(payload, dict)
            or payload.get("schema") != "IAOGPT_GPT_PROVIDER_CANDIDATES_V1"
            or isinstance(payload.get("generated_at"), bool)
            or not isinstance(payload.get("generated_at"), int)
            or time.time() - payload["generated_at"] > max_age_seconds
            or payload["generated_at"] > time.time() + 60
            or not isinstance(payload.get("peers"), list)):
        return []
    result = []
    seen = set()
    for item in payload["peers"][:MAX_PEERS]:
        if not isinstance(item, dict):
            continue
        peer_id = item.get("peer_id")
        addresses = item.get("multiaddrs")
        if (not isinstance(peer_id, str) or not 20 <= len(peer_id) <= 120
                or peer_id in seen or not isinstance(addresses, list)):
            continue
        valid = [
            address for address in addresses[:8]
            if isinstance(address, str)
            and is_public_dialable_multiaddr(
                address if "/p2p/" in address else address.rstrip("/") + "/p2p/" + peer_id,
                expected_peer_id=peer_id,
            )
        ]
        if not valid:
            continue
        seen.add(peer_id)
        result.append({
            "peer_id": peer_id,
            "multiaddrs": valid,
            "status": "DISCOVERED_UNVERIFIED",
            "granted_capabilities": [],
        })
    return result
