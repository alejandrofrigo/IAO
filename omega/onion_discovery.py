"""Bounded discovery of signed IAOGPT peers through Tor and HTTPS directories.

Directory feeds are discovery inputs only: every record is self-signed,
time-bounded, and checked before it becomes a dial candidate. Discovery never
grants membership, resource access, or permission to execute code.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from omega.dht_record_store import validate_iao_peer_record

MAX_FEEDS = 8
MAX_RECORDS_PER_FEED = 128
MAX_RESPONSE_BYTES = 1_048_576
ONION_HOST_RE = re.compile(r"^[a-z2-7]{56}\.onion$", re.ASCII)


def build_onion_peer_multiaddr(
    onion_hostname: str, peer_id: str, *, port: int = 4001,
) -> str:
    """Build the peer-bound v3 onion multiaddr advertised in signed records."""
    if not isinstance(onion_hostname, str) or not ONION_HOST_RE.fullmatch(onion_hostname):
        raise ValueError("ONION_HOSTNAME_INVALID")
    if (
        not isinstance(peer_id, str) or not 16 <= len(peer_id) <= 128
        or not re.fullmatch(r"[A-Za-z0-9]+", peer_id, re.ASCII)
    ):
        raise ValueError("ONION_PEER_ID_INVALID")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("ONION_PEER_PORT_INVALID")
    return f"/onion3/{onion_hostname[:-6]}:{port}/p2p/{peer_id}"


def build_peer_record_listen_addresses(
    listen_addresses: list[str], onion_hostname: str | None, peer_id: str,
    *, onion_port: int = 4001,
) -> list[str]:
    """Keep public listen addresses and reserve a signed slot for the onion route."""
    result: list[str] = []
    address_limit = 15 if onion_hostname else 16
    for address in listen_addresses:
        if (
            isinstance(address, str) and address.startswith("/")
            and len(address) <= 512 and address not in result
        ):
            result.append(address)
        if len(result) >= address_limit:
            break
    if onion_hostname:
        onion_address = build_onion_peer_multiaddr(
            onion_hostname, peer_id, port=onion_port,
        )
        if onion_address not in result:
            result.append(onion_address)
    return result[:16]


def _valid_feed_url(value: Any) -> bool:
    """Accept only HTTP(S) URLs whose host is a Tor v3 onion service."""
    if not isinstance(value, str) or len(value) > 2048:
        return False
    try:
        parsed = urlsplit(value)
        return (
            parsed.scheme in {"http", "https"}
            and parsed.hostname is not None
            and ONION_HOST_RE.fullmatch(parsed.hostname.lower()) is not None
            and parsed.username is None and parsed.password is None
            and parsed.fragment == ""
        )
    except ValueError:
        return False


def _valid_https_feed_url(value: Any) -> bool:
    """Accept public HTTPS directory URLs; onion hosts must use the Tor path."""
    if not isinstance(value, str) or len(value) > 2048:
        return False
    try:
        parsed = urlsplit(value)
        hostname = (parsed.hostname or "").lower()
        if (
            parsed.scheme != "https" or not hostname or "." not in hostname
            or hostname.endswith(".onion")
            or hostname.endswith((".localhost", ".local", ".internal"))
            or parsed.username is not None or parsed.password is not None
            or parsed.fragment != ""
        ):
            return False
        try:
            ipaddress.ip_address(hostname)
            return False
        except ValueError:
            pass
        # Accessing .port also rejects malformed port values.
        _ = parsed.port
        return True
    except ValueError:
        return False


def _load_config(config_path: Path) -> dict[str, Any]:
    if config_path.is_symlink() or not config_path.is_file():
        return {}
    try:
        value = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _load_feed_urls(config_path: Path) -> list[str]:
    feeds = _load_config(config_path).get("tor_onion_feeds", [])
    if not isinstance(feeds, list):
        return []
    result: list[str] = []
    for item in feeds[:MAX_FEEDS * 4]:
        if _valid_feed_url(item) and item not in result:
            result.append(item)
        if len(result) >= MAX_FEEDS:
            break
    return result


def _load_https_feed_urls(config_path: Path) -> list[str]:
    feeds = _load_config(config_path).get("tor_https_feeds", [])
    if not isinstance(feeds, list):
        return []
    result: list[str] = []
    for item in feeds[:MAX_FEEDS * 4]:
        if _valid_https_feed_url(item) and item not in result:
            result.append(item)
        if len(result) >= MAX_FEEDS:
            break
    return result


def fetch_onion_peer_feed(
    config_path: str | Path,
    *,
    socks_host: str | None = None,
    socks_port: int | None = None,
) -> dict[str, Any]:
    """Fetch signed onion directories via Tor and HTTPS mirrors via direct TLS."""
    config = Path(config_path)
    onion_feeds = _load_feed_urls(config)
    https_feeds = _load_https_feed_urls(config)
    feeds = [(url, "tor") for url in onion_feeds]
    feeds.extend((url, "https") for url in https_feeds)

    result: dict[str, Any] = {
        "enabled": bool(feeds),
        "status": "NO_ONION_FEEDS_CONFIGURED" if not feeds else "FETCH_PENDING",
        "feeds_configured": len(feeds),
        "onion_feeds_configured": len(onion_feeds),
        "https_feeds_configured": len(https_feeds),
        "feeds_fetched": 0,
        "onion_feeds_fetched": 0,
        "https_feeds_fetched": 0,
        "records_seen": 0,
        "records_verified": 0,
        "records_rejected": 0,
        "candidates": [],
        "errors": [],
    }
    if not feeds:
        return result

    host = socks_host or os.environ.get("IAO_TOR_SOCKS_HOST", "peer-tor")
    try:
        port = int(socks_port or os.environ.get("IAO_TOR_SOCKS_PORT", "9050"))
    except (TypeError, ValueError):
        port = 9050
    tor_proxy = None
    if onion_feeds:
        if isinstance(host, str) and host and 1 <= port <= 65535:
            tor_proxy = f"socks5h://{host}:{port}"
        else:
            result["errors"].append("TOR_SOCKS_CONFIGURATION_INVALID")

    try:
        import requests
    except ImportError:
        result["status"] = "DIRECTORY_HTTP_CLIENT_UNAVAILABLE"
        return result

    session = requests.Session()
    session.trust_env = False
    seen: set[str] = set()
    for url, transport in feeds:
        if transport == "tor" and tor_proxy is None:
            continue
        response = None
        try:
            proxies = (
                {"http": tor_proxy, "https": tor_proxy}
                if transport == "tor" else {}
            )
            response = session.get(
                url, proxies=proxies,
                timeout=(5, 12), allow_redirects=False, stream=True,
                headers={
                    "Accept": "application/json",
                    "User-Agent": "IAOGPT-Peer-Directory/1",
                },
            )
            if response.status_code != 200:
                raise ValueError(f"HTTP_STATUS_{response.status_code}")
            chunks = bytearray()
            for chunk in response.iter_content(chunk_size=65536):
                if chunk:
                    chunks.extend(chunk)
                    if len(chunks) > MAX_RESPONSE_BYTES:
                        raise ValueError("DIRECTORY_RESPONSE_TOO_LARGE")
            document = json.loads(bytes(chunks).decode("utf-8"))
            if (
                not isinstance(document, dict)
                or document.get("schema") != "IAOGPT_ONION_PEER_DIRECTORY_V1"
                or not isinstance(document.get("records"), list)
            ):
                raise ValueError("DIRECTORY_SCHEMA_INVALID")
            result["feeds_fetched"] += 1
            result["onion_feeds_fetched" if transport == "tor" else "https_feeds_fetched"] += 1

            for item in document["records"][:MAX_RECORDS_PER_FEED]:
                result["records_seen"] += 1
                try:
                    if not isinstance(item, dict) or set(item) != {"key", "value"}:
                        raise ValueError("DIRECTORY_RECORD_ENVELOPE_INVALID")
                    value = item["value"]
                    if not isinstance(value, dict):
                        raise ValueError("DIRECTORY_RECORD_VALUE_INVALID")
                    raw = json.dumps(
                        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                    ).encode("utf-8")
                    record = validate_iao_peer_record(item["key"], raw)
                    peer_id = record.get("libp2p_peer_id")
                    if not isinstance(peer_id, str) or not 16 <= len(peer_id) <= 128:
                        raise ValueError("DIRECTORY_LIBP2P_PEER_ID_INVALID")
                    hostname = record.get("onion_hostname")
                    if not isinstance(hostname, str) or not ONION_HOST_RE.fullmatch(hostname):
                        raise ValueError("DIRECTORY_ONION_HOSTNAME_INVALID")
                    raw_addresses = record.get("listen_addresses", [])
                    if not isinstance(raw_addresses, list):
                        raise ValueError("DIRECTORY_LISTEN_ADDRESSES_INVALID")
                    addresses = []
                    for address in raw_addresses:
                        if (
                            isinstance(address, str)
                            and address.startswith("/onion3/")
                            and address.endswith("/p2p/" + peer_id)
                            and ("/onion3/" + hostname[:-6] + ":") in address
                            and len(address) <= 512
                            and address not in addresses
                        ):
                            addresses.append(address)
                    if not addresses:
                        raise ValueError("DIRECTORY_HAS_NO_PEER_BOUND_ONION_ADDRESS")
                    if peer_id in seen:
                        continue
                    seen.add(peer_id)
                    result["candidates"].append({
                        "peer_id": peer_id,
                        "multiaddrs": addresses[:4],
                        "source": (
                            "tor_onion_signed_directory"
                            if transport == "tor" else "https_signed_onion_directory"
                        ),
                        "signed_record_key": item["key"],
                    })
                    result["records_verified"] += 1
                except Exception as error:
                    result["records_rejected"] += 1
                    if len(result["errors"]) < 16:
                        result["errors"].append(type(error).__name__ + ":" + str(error)[:120])
        except Exception as error:
            if len(result["errors"]) < 16:
                result["errors"].append(
                    transport.upper() + ":" + type(error).__name__ + ":" + str(error)[:120]
                )
        finally:
            close = getattr(response, "close", None)
            if callable(close):
                close()
    session.close()
    result["status"] = (
        "SIGNED_ONION_PEERS_DISCOVERED" if result["records_verified"]
        else "DIRECTORIES_FETCHED_NO_VERIFIED_PEERS" if result["feeds_fetched"]
        else "DIRECTORY_FEED_FETCH_FAILED"
    )
    return result
