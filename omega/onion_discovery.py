"""Bounded onion-directory discovery for signed IAOGPT peer records.

Onion feeds are discovery inputs only: every record is self-signed, time-bounded,
and checked before it becomes a dial candidate. Discovery never grants admission.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from omega.dht_record_store import validate_iao_peer_record

MAX_FEEDS = 8
MAX_RECORDS_PER_FEED = 64
MAX_RESPONSE_BYTES = 1_048_576
ONION_HOST_RE = re.compile(r"^[a-z2-7]{56}\.onion$", re.ASCII)


def _valid_feed_url(value: Any) -> bool:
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


def _load_feed_urls(config_path: Path) -> list[str]:
    if config_path.is_symlink() or not config_path.is_file():
        return []
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    feeds = config.get("tor_onion_feeds", []) if isinstance(config, dict) else []
    if not isinstance(feeds, list):
        return []
    result: list[str] = []
    for item in feeds[:MAX_FEEDS * 4]:
        if _valid_feed_url(item) and item not in result:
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
    """Fetch configured v3 onion directories over Tor and validate signed peers."""
    host = socks_host or os.environ.get("IAO_TOR_SOCKS_HOST", "peer-tor")
    try:
        port = int(socks_port or os.environ.get("IAO_TOR_SOCKS_PORT", "9050"))
    except (TypeError, ValueError):
        port = 9050
    feeds = _load_feed_urls(Path(config_path))
    result: dict[str, Any] = {
        "enabled": bool(feeds),
        "status": "NO_ONION_FEEDS_CONFIGURED" if not feeds else "FETCH_PENDING",
        "feeds_configured": len(feeds),
        "feeds_fetched": 0,
        "records_seen": 0,
        "records_verified": 0,
        "records_rejected": 0,
        "candidates": [],
        "errors": [],
    }
    if not feeds:
        return result
    if not isinstance(host, str) or not host or not 1 <= port <= 65535:
        result["status"] = "TOR_SOCKS_CONFIGURATION_INVALID"
        return result
    try:
        import requests
    except ImportError:
        result["status"] = "TOR_HTTP_CLIENT_UNAVAILABLE"
        return result

    session = requests.Session()
    session.trust_env = False
    proxy = f"socks5h://{host}:{port}"
    seen: set[str] = set()
    for url in feeds:
        try:
            response = session.get(
                url, proxies={"http": proxy, "https": proxy},
                timeout=(5, 12), allow_redirects=False, stream=True,
                headers={"Accept": "application/json", "User-Agent": "IAOGPT-Onion-Discovery/1"},
            )
            if response.status_code != 200:
                raise ValueError(f"HTTP_STATUS_{response.status_code}")
            chunks = bytearray()
            for chunk in response.iter_content(chunk_size=65536):
                if chunk:
                    chunks.extend(chunk)
                    if len(chunks) > MAX_RESPONSE_BYTES:
                        raise ValueError("ONION_FEED_RESPONSE_TOO_LARGE")
            document = json.loads(bytes(chunks).decode("utf-8"))
            if (not isinstance(document, dict)
                    or document.get("schema") != "IAOGPT_ONION_PEER_DIRECTORY_V1"
                    or not isinstance(document.get("records"), list)):
                raise ValueError("ONION_FEED_SCHEMA_INVALID")
            result["feeds_fetched"] += 1
            for item in document["records"][:MAX_RECORDS_PER_FEED]:
                result["records_seen"] += 1
                try:
                    if not isinstance(item, dict) or set(item) != {"key", "value"}:
                        raise ValueError("ONION_FEED_RECORD_ENVELOPE_INVALID")
                    value = item["value"]
                    if not isinstance(value, dict):
                        raise ValueError("ONION_FEED_RECORD_VALUE_INVALID")
                    raw = json.dumps(
                        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                    ).encode("utf-8")
                    record = validate_iao_peer_record(item["key"], raw)
                    peer_id = record.get("libp2p_peer_id")
                    if not isinstance(peer_id, str) or not 16 <= len(peer_id) <= 128:
                        raise ValueError("ONION_FEED_LIBP2P_PEER_ID_INVALID")
                    addresses = []
                    for address in record.get("listen_addresses", []):
                        if (isinstance(address, str)
                                and address.startswith("/onion3/")
                                and address.endswith("/p2p/" + peer_id)
                                and record.get("onion_hostname")
                                and ("/onion3/" + record["onion_hostname"][:-6] + ":") in address
                                and len(address) <= 512
                                and address not in addresses):
                            addresses.append(address)
                    if not addresses or not record.get("onion_hostname"):
                        raise ValueError("ONION_FEED_HAS_NO_PEER_BOUND_ONION_ADDRESS")
                    if peer_id in seen:
                        continue
                    seen.add(peer_id)
                    result["candidates"].append({
                        "peer_id": peer_id,
                        "multiaddrs": addresses[:4],
                        "source": "tor_onion_signed_directory",
                        "signed_record_key": item["key"],
                    })
                    result["records_verified"] += 1
                except Exception as error:
                    result["records_rejected"] += 1
                    if len(result["errors"]) < 16:
                        result["errors"].append(type(error).__name__ + ":" + str(error)[:120])
        except Exception as error:
            if len(result["errors"]) < 16:
                result["errors"].append(type(error).__name__ + ":" + str(error)[:120])
    session.close()
    result["status"] = (
        "SIGNED_ONION_PEERS_DISCOVERED" if result["records_verified"]
        else "ONION_FEEDS_FETCHED_NO_VERIFIED_PEERS" if result["feeds_fetched"]
        else "ONION_FEED_FETCH_FAILED"
    )
    return result
