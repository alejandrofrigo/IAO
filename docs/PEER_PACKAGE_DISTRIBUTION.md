# IAOGPT peer package distribution

## Public release

The `Publish verifiable IAOGPT peer distribution` workflow creates an immutable GitHub Release for each qualifying commit on `main`. It publishes:
- `iaogpt-peer-portable.zip`
- `iaogpt-peer-portable.zip.sha256`
- `iaogpt-peer-manifest.json`
- GitHub build provenance attestation for the ZIP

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

## Trust and safety

- Ed25519 proves that the announcement was signed by the included publisher key. It does not by itself establish that the key belongs to the official project. Pin/verify the publisher key out of band and verify GitHub build provenance.
- DHT and GossipSub distribute signed metadata, not executable payloads.
- Receiving, caching, forwarding or downloading an announcement never installs software, grants membership, or enables remote execution.
- Each recipient chooses whether to download and install. The existing bilateral Ed25519 admission and local-consent gates remain unchanged.
- The system has no global Dark Web broadcast primitive. It propagates only across reachable DHT/GossipSub participants and configured onion services; universal receipt cannot be guaranteed.
- The release publisher and peer runtime do not stop or cancel existing federation cycles. Workflow concurrency is isolated and `cancel-in-progress: false`.
