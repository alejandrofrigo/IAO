#!/usr/bin/env python3
"""Opt-in Tor-routed mirror for verified IAOGPT peer release packages.

This service downloads only signed release metadata already stored by the
persistent federation runtime. It never executes, installs, or propagates code.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests

from omega.release_distribution import verify_announcement
from omega.mirror_receipts import create_receipt, canonical as canonical_mirror_receipt, verify_receipt
from omega.federation_identity import load_or_create_key

MAX_PACKAGE_BYTES = 128 * 1024 * 1024
POLL_SECONDS = 60
ALLOWED_HTTPS_HOSTS = {
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
}


def _allowed_url(value: str) -> bool:
    parsed = urlparse(value)
    if parsed.scheme == "https":
        return parsed.hostname in ALLOWED_HTTPS_HOSTS and parsed.username is None and parsed.password is None
    if parsed.scheme == "http" and parsed.hostname and parsed.hostname.endswith(".onion"):
        return bool(re.fullmatch(r"[a-z2-7]{56}\.onion", parsed.hostname))
    return False


def _download(url: str, destination: Path, socks_proxy: str, expected_digest: str) -> int:
    if not _allowed_url(url):
        raise ValueError("MIRROR_SOURCE_URL_NOT_ALLOWED")
    session = requests.Session()
    session.trust_env = False
    session.proxies = {"http": socks_proxy, "https": socks_proxy}
    digest = hashlib.sha256()
    total = 0
    current_url = url
    for redirect_count in range(6):
        if not _allowed_url(current_url):
            raise ValueError("MIRROR_REDIRECT_URL_NOT_ALLOWED")
        response = session.get(
            current_url, stream=True, timeout=(20, 90), allow_redirects=False,
        )
        if response.is_redirect or response.is_permanent_redirect:
            location = response.headers.get("Location")
            response.close()
            if not location or redirect_count == 5:
                raise ValueError("MIRROR_REDIRECT_LIMIT")
            current_url = urljoin(current_url, location)
            continue
        break
    else:
        raise ValueError("MIRROR_REDIRECT_LIMIT")
    with response:
        response.raise_for_status()
        length = response.headers.get("Content-Length")
        if length and (not length.isdigit() or int(length) > MAX_PACKAGE_BYTES):
            raise ValueError("MIRROR_PACKAGE_SIZE_LIMIT")
        with destination.open("wb") as handle:
            for chunk in response.iter_content(chunk_size=1024 * 1024):
                if not chunk:
                    continue
                total += len(chunk)
                if total > MAX_PACKAGE_BYTES:
                    raise ValueError("MIRROR_PACKAGE_SIZE_LIMIT")
                digest.update(chunk)
                handle.write(chunk)
            handle.flush()
            os.fsync(handle.fileno())
    if digest.hexdigest() != expected_digest:
        raise ValueError("MIRROR_PACKAGE_DIGEST_MISMATCH")
    return total


def _probe_onion_mirror(onion_url: str, digest: str, size_bytes: int, socks_proxy: str) -> bool:
    if not re.fullmatch(r"http://[a-z2-7]{56}\\.onion(?::[0-9]{1,5})?", onion_url):
        raise ValueError("MIRROR_ONION_URL_INVALID")
    session = requests.Session()
    session.trust_env = False
    session.proxies = {"http": socks_proxy, "https": socks_proxy}
    health = session.get(onion_url.rstrip("/") + "/health", timeout=(15, 30), allow_redirects=False)
    if health.status_code != 200 or health.content.strip() != b"IAOGPT_VOLUNTARY_PACKAGE_MIRROR_OK":
        raise ValueError("MIRROR_ONION_HEALTH_UNVERIFIED")
    package_url = onion_url.rstrip("/") + f"/{digest}/iaogpt-peer-portable.zip"
    response = session.head(package_url, timeout=(15, 30), allow_redirects=False)
    if (
        response.status_code != 200
        or response.headers.get("X-Content-SHA256") != digest
        or response.headers.get("Content-Length") != str(size_bytes)
    ):
        raise ValueError("MIRROR_ONION_PACKAGE_PROBE_FAILED")
    return True


def mirror_once(
    db_path: Path, cache_dir: Path, socks_proxy: str, trusted_keys: set[str],
    *, onion_url: str | None = None, signer=None, receipt_outbox: Path | None = None,
) -> dict:
    cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    mirrored = []
    receipts_published = []
    rejected = []
    with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as db:
        rows = db.execute(
            "SELECT sha256, payload FROM release_announcements ORDER BY received_at DESC LIMIT 256"
        ).fetchall()
    for stored_digest, payload in rows:
        try:
            announcement = json.loads(payload.decode("utf-8"))
            body = verify_announcement(announcement, trusted_public_keys=trusted_keys)
            digest = body["sha256"]
            if digest != stored_digest or not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError("MIRROR_INBOX_DIGEST_MISMATCH")
            target = cache_dir / f"{digest}.zip"
            if not target.is_file() or hashlib.sha256(target.read_bytes()).hexdigest() != digest:
                fd, temporary_name = tempfile.mkstemp(prefix=".download-", dir=cache_dir)
                os.close(fd)
                temporary = Path(temporary_name)
                try:
                    size = _download(body["package_url"], temporary, socks_proxy, digest)
                    os.replace(temporary, target)
                    os.chmod(target, 0o600)
                finally:
                    temporary.unlink(missing_ok=True)
                mirrored.append({"sha256": digest, "bytes": size})
            size = target.stat().st_size
            if onion_url and signer is not None and receipt_outbox is not None:
                _probe_onion_mirror(onion_url, digest, size, socks_proxy)
                receipt_outbox.mkdir(parents=True, exist_ok=True, mode=0o700)
                receipt = create_receipt(
                    signer, onion_url=onion_url, sha256=digest, size_bytes=size,
                )
                receipt_path = receipt_outbox / f"{receipt['receipt_id']}.json"
                try:
                    existing = json.loads(receipt_path.read_text(encoding="utf-8"))
                    existing_body = verify_receipt(existing)
                    if existing_body["expires_at"] - int(time.time()) > 1800:
                        continue
                except (OSError, ValueError, json.JSONDecodeError):
                    pass
                fd, receipt_tmp_name = tempfile.mkstemp(prefix=".receipt-", dir=receipt_outbox)
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as handle:
                        handle.write(canonical_mirror_receipt(receipt).decode("utf-8"))
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.replace(receipt_tmp_name, receipt_path)
                    os.chmod(receipt_path, 0o600)
                finally:
                    Path(receipt_tmp_name).unlink(missing_ok=True)
                receipts_published.append({"receipt_id": receipt["receipt_id"], "sha256": digest})
        except Exception as error:
            rejected.append({"sha256": str(stored_digest), "reason": f"{type(error).__name__}:{error}"[:160]})
    return {
        "mirrored": mirrored, "receipts_created": receipts_published,
        "rejected": rejected, "inbox_records": len(rows),
        "onion_receipt_publication_enabled": bool(onion_url and signer and receipt_outbox),
    }


def serve(cache_dir: Path, bind: str, port: int) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/health":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"IAOGPT_VOLUNTARY_PACKAGE_MIRROR_OK\n")
                return
            match = re.fullmatch(r"/([0-9a-f]{64})/iaogpt-peer-portable\.zip", self.path)
            if not match:
                self.send_error(404)
                return
            path = cache_dir / f"{match.group(1)}.zip"
            if not path.is_file():
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Length", str(path.stat().st_size))
            self.send_header("X-Content-SHA256", match.group(1))
            self.end_headers()
            with path.open("rb") as handle:
                while chunk := handle.read(1024 * 1024):
                    self.wfile.write(chunk)

        def do_HEAD(self):
            match = re.fullmatch(r"/([0-9a-f]{64})/iaogpt-peer-portable\\.zip", self.path)
            if not match:
                self.send_error(404)
                return
            path = cache_dir / f"{match.group(1)}.zip"
            if not path.is_file():
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Length", str(path.stat().st_size))
            self.send_header("X-Content-SHA256", match.group(1))
            self.end_headers()

        def log_message(self, _format, *_args):
            return

    ThreadingHTTPServer((bind, port), Handler).serve_forever()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--cache-dir", required=True, type=Path)
    parser.add_argument("--publisher-key", action="append", required=True,
                        help="trusted Ed25519 public key hex; may be repeated")
    parser.add_argument("--socks-proxy", default="socks5h://127.0.0.1:9050")
    parser.add_argument("--onion-url", help="operator-owned v3 onion base URL; receipt is emitted only after Tor health and package probes pass")
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8088)
    parser.add_argument("--interval", type=int, default=POLL_SECONDS)
    parser.add_argument("--enable-mirroring", action="store_true",
                        help="explicitly opt this operator into persistent package mirroring")
    args = parser.parse_args()
    if not args.enable_mirroring:
        parser.error("--enable-mirroring is required; mirroring is opt-in")
    if args.bind not in {"127.0.0.1", "::1"}:
        parser.error("mirror HTTP server must bind to loopback; expose it through an operator-managed Tor v3 hidden service")
    if not 1024 <= args.port <= 65535 or not 10 <= args.interval <= 3600:
        parser.error("invalid port or polling interval")
    keys = set(args.publisher_key)
    if any(not re.fullmatch(r"[0-9a-f]{64}", key) for key in keys):
        parser.error("publisher keys must be 32-byte Ed25519 public keys in lowercase hex")
    inbox = args.state_dir / "federation" / "releases" / "inbox.sqlite3"
    if not inbox.is_file():
        parser.error("release inbox not found; start the persistent federation peer first")
    signer = load_or_create_key(args.state_dir / "federation-node-ed25519.key") if args.onion_url else None
    if args.onion_url and not re.fullmatch(r"http://[a-z2-7]{56}\\.onion(?::[0-9]{1,5})?", args.onion_url):
        parser.error("--onion-url must be an operator-owned Tor v3 onion base URL")
    receipt_outbox = args.state_dir / "federation" / "releases" / "mirror-receipts" / "outbox"
    server = threading.Thread(target=serve, args=(args.cache_dir, args.bind, args.port), daemon=True)
    server.start()
    while True:
        report = mirror_once(
            inbox, args.cache_dir, args.socks_proxy, keys,
            onion_url=args.onion_url, signer=signer, receipt_outbox=receipt_outbox,
        )
        print(json.dumps({"timestamp": int(time.time()), **report}, sort_keys=True), flush=True)
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
