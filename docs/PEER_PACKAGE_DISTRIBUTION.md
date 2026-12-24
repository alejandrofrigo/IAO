# IAOGPT peer package distribution

## Public release

The `Publish verifiable IAOGPT peer distribution` workflow creates an immutable GitHub Release for each qualifying commit on `main`. It publishes:
- `iaogpt-peer-portable.zip`
- `iaogpt-peer-portable.zip.sha256`
- `iaogpt-peer-manifest.json`
- GitHub build provenance attestation for the ZIP

The package metadata supports Python `>=3.12,<3.14`; distribution CI and publishing therefore run on Python 3.12 rather than the runner's changing system-default interpreter.

Verify the SHA-256 and the GitHub provenance before running an installer. The release manifest identifies the exact source commit and archive digest. A release is not proof of a running peer or federation admission.

## Enable peer-to-peer announcement

On an operator-controlled persistent peer, create this file:

`$IAO_STATE_DIR/federation/libp2p/release-announcement.json`

Example (replace every placeholder with the matching immutable release data):

```json
{
  "version": "peer-<commit>",
  "commit": "<40-or-64-character-commit-sha>",
  "sha256": "<64-character-zip-sha256>",
  "package_url": "https://github.com/alejandrofrigo/IAO/releases/download/<tag>/iaogpt-peer-portable.zip",
  "manifest_url": "https://github.com/alejandrofrigo/IAO/releases/download/<tag>/iaogpt-peer-manifest.json",
  "onion_url": null
}
```

The already-running peer reads this file on each normal federation cycle. When its local federation consent is enabled, it signs the announcement with its persistent Ed25519 federation identity, publishes the signed record to the `/iaogpt-release/<sha256>` DHT namespace, and publishes it on GossipSub topic `/iaogpt/distribution/peer-package/1.0.0`. Other participating peers validate the signature, digest syntax and expiry, then persist the announcement in their local release inbox. The announcement is metadata; the ZIP is fetched separately from one of the advertised URLs.

For Tor distribution, set `onion_url` only after an operator has configured a Tor v3 HTTP hidden service that actually serves the exact same ZIP bytes at that URL. The peer's ordinary libp2p onion endpoint is not automatically an HTTP file server. Do not invent an onion address or advertise an endpoint before testing it from an independent Tor client.

### Automatic signed onion mirror receipts

When `--onion-url` is supplied, the mirror does **not** announce the address merely because it was configured. On each poll it first verifies the cached ZIP against its SHA-256, then reaches its own v3 onion URL through the configured Tor SOCKS proxy and requires:
- `GET /health` to return the exact mirror health marker;
- `HEAD /<sha256>/iaogpt-peer-portable.zip` to return HTTP 200, the expected content length, and the matching `X-Content-SHA256` header.

Only after both probes pass does it create or refresh a signed Ed25519 receipt in:

`$IAO_STATE_DIR/federation/releases/mirror-receipts/outbox/<receipt_id>.json`

The receipt binds the onion URL, content digest, exact package path, byte length, mirror public key, issue/expiry times, and a stable receipt ID. The persistent federation node reads this outbox during its existing cycle and publishes new/renewed receipts to DHT namespace `/iaogpt-mirror/<receipt_id>` and GossipSub topic `/iaogpt/distribution/onion-mirror/1.0.0`. It persists newer receipts received from other peers in the same release inbox database. A SQLite publication watermark prevents unchanged receipts from being rebroadcast every cycle; expired receipts are refreshed by the mirror process after a new successful probe.

A receipt is a signed operator assertion plus a successful probe performed by that mirror through Tor at issuance time; it is not a permanent uptime guarantee or an independent third-party audit. Recipients should probe the onion endpoint themselves through Tor and re-check the full ZIP SHA-256 before relying on it. Receipts expire after at most six hours. No receipt is created when the onion service is unreachable, the package route fails, or the digest/size headers do not match. The existing federation scheduler, admission process, and unrelated cycles are not cancelled by this feature.

## Trust and safety

- Ed25519 proves that the announcement was signed by the included publisher key. It does not by itself establish that the key belongs to the official project. Pin/verify the publisher key out of band and verify GitHub build provenance.
- DHT and GossipSub distribute signed metadata, not executable payloads.
- Receiving, caching, forwarding or downloading an announcement never installs software, grants membership, or enables remote execution.
- Each recipient chooses whether to download and install. The existing bilateral Ed25519 admission and local-consent gates remain unchanged.
- The system has no global Dark Web broadcast primitive. It propagates only across reachable DHT/GossipSub participants and configured onion services; universal receipt cannot be guaranteed.
- The release publisher and peer runtime do not stop or cancel existing federation cycles. Workflow concurrency is isolated and `cancel-in-progress: false`.

## Voluntary Tor package mirrors

A peer operator may opt into maintaining a persistent mirror after the federation runtime has created the local release inbox. Install the optional Tor client dependencies with `pip install -e ".[tor,p2p]"`, ensure a local Tor SOCKS listener is available (default `127.0.0.1:9050`), and start the mirror with a publisher public key that has been verified out of band:

```sh
python tools/iao_peer_package_mirror.py \
  --state-dir "$IAO_STATE_DIR" \
  --cache-dir "$IAO_STATE_DIR/release-cache" \
  --publisher-key "<64-hex-character-pinned-publisher-key>" \
  --socks-proxy "socks5h://127.0.0.1:9050" \
  --onion-url "http://<56-character-v3-onion-host>.onion" \
  --enable-mirroring
```

Mirroring is deliberately opt-in. The process reads only announcements already persisted by the federation runtime, downloads only from the allowlisted GitHub release hosts or v3 onion URLs through Tor SOCKS, checks the pinned Ed25519 publisher key, enforces a 128 MiB package limit, follows only bounded allowlisted redirects, and verifies the full SHA-256 before storing a content-addressed ZIP. It never executes or installs the downloaded package. It serves only cached ZIP files on loopback at `127.0.0.1:8088`.

To expose that local mirror as a Tor v3 hidden service, an operator must configure their own Tor daemon with a mapping equivalent to:

```text
HiddenServiceDir /var/lib/tor/iaogpt-peer-mirror/
HiddenServiceVersion 3
HiddenServicePort 80 127.0.0.1:8088
```

Tor generates the onion hostname in the hidden-service directory. The operator must independently test that onion URL and publish it as a mirror endpoint through a separately signed mirror receipt or release announcement. This repository does not invent an onion address, modify an external host's Tor configuration, or claim a hidden service is live. Each mirror operator controls its storage quota, uptime, and whether to continue mirroring. There is no global Dark Web broadcast or guarantee that every hidden service will receive the package.
