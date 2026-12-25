"""Import public GitHub Actions discovery observations into a persistent peer inbox.

The feed is untrusted candidate data. It never grants membership or capabilities;
the running libp2p node must still complete its local-consent-gated signed handshake.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

MAX_FEED_BYTES = 1_000_000
MAX_FEED_AGE_SECONDS = 48 * 60 * 60


def _read_feed(url: str, *, timeout: float = 8.0) -> dict[str, Any]:
    if not isinstance(url, str) or not url.startswith("https://raw.githubusercontent.com/"):
        raise ValueError("FEDERATION_EVIDENCE_FEED_URL_INVALID")
    request = urllib.request.Request(
        url, headers={"Accept": "application/json", "User-Agent": "IAOGPT-federation-evidence/1"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        if response.status != 200:
            raise ValueError("FEDERATION_EVIDENCE_FEED_HTTP_STATUS")
        payload = response.read(MAX_FEED_BYTES + 1)
    if len(payload) > MAX_FEED_BYTES:
        raise ValueError("FEDERATION_EVIDENCE_FEED_TOO_LARGE")
    try:
        value = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("FEDERATION_EVIDENCE_FEED_INVALID_JSON") from exc
    if not isinstance(value, dict):
        raise ValueError("FEDERATION_EVIDENCE_FEED_INVALID_ROOT")
    return value


def import_public_feed(
    inbox: Any, cursor_path: str | Path, *, url: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Import optional transitional feed data; candidates remain unverified.

    With no explicitly configured URL, the node stays fully on its native
    peer-to-peer discovery path and performs no central-feed network request.
    """
    if not isinstance(url, str) or not url.strip():
        return {"status": "DISABLED_NO_CENTRAL_FEED", "observed": 0}
    import time
    current = time.time() if now is None else float(now)
    feed = _read_feed(url)
    if feed.get("schema") != "iaogpt.federation-evidence-feed.v1":
        raise ValueError("FEDERATION_EVIDENCE_FEED_SCHEMA_MISMATCH")
    if feed.get("status") != "READY_FOR_ADMISSION_ATTEMPT":
        return {"status": "NO_READY_EVIDENCE", "observed": 0}
    source = feed.get("source")
    evidence = feed.get("evidence")
    if not isinstance(source, dict) or not isinstance(evidence, dict):
        raise ValueError("FEDERATION_EVIDENCE_FEED_SOURCE_INVALID")
    run_id = str(source.get("run_id", ""))
    commit_sha = source.get("commit_sha")
    if (not run_id.isdigit() or not isinstance(commit_sha, str)
            or len(commit_sha) != 40
            or any(ch not in "0123456789abcdef" for ch in commit_sha.lower())
            or source.get("conclusion") != "success"):
        raise ValueError("FEDERATION_EVIDENCE_FEED_PROVENANCE_INVALID")
    created_at = feed.get("created_at")
    if (not isinstance(created_at, (int, float))
            or current - float(created_at) > MAX_FEED_AGE_SECONDS
            or current - float(created_at) < -300):
        raise ValueError("FEDERATION_EVIDENCE_FEED_STALE")
    peers = evidence.get("discovered_peers")
    if not isinstance(peers, list):
        raise ValueError("FEDERATION_EVIDENCE_FEED_PEERS_INVALID")

    digest = hashlib.sha256(
        json.dumps(feed, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    cursor = Path(cursor_path)
    try:
        previous = cursor.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        previous = ""
    if previous == digest:
        return {"status": "UNCHANGED", "observed": 0, "digest": digest}

    records = []
    for peer in peers[:128]:
        if not isinstance(peer, dict):
            continue
        peer_id, addresses = peer.get("peer_id"), peer.get("multiaddrs")
        if not isinstance(peer_id, str) or not 20 <= len(peer_id) <= 120:
            continue
        if not isinstance(addresses, list):
            continue
        clean = [
            addr for addr in addresses[:16]
            if isinstance(addr, str) and addr.startswith("/") and len(addr) <= 512
            and all(32 < ord(ch) < 127 for ch in addr)
        ]
        if clean:
            records.append({
                "peer_id": peer_id,
                "multiaddrs": clean,
                "source": "github_actions:" + run_id,
            })
    observed = inbox.observe(records)
    cursor.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=".feed-cursor-", dir=str(cursor.parent))
    try:
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write(digest + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, cursor)
        os.chmod(cursor, 0o600)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return {
        "status": "IMPORTED_AS_UNVERIFIED_CANDIDATES",
        "observed": observed,
        "digest": digest,
        "source_run_id": run_id,
        "source_commit_sha": commit_sha,
    }
