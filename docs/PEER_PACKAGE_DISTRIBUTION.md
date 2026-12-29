# IAOGPT peer-to-peer package distribution

## One distribution path: authenticated peers

IAOGPT release packages are not published to GitHub Releases, hosted artifact stores, vendor CDNs, HTTPS mirrors, or a central package registry. The sovereign distribution path is peer-to-peer.

A peer creates an Ed25519-signed \`IAOGPT_PEER_PACKAGE_DISTRIBUTION_V2\` announcement containing only:

- version and source commit;
- SHA-256 digest of the package;
- the publisher's libp2p PeerID;
- publisher public key and identity binding;
- issue and expiry times.

The announcement contains **no package URL, manifest URL, onion HTTP URL, or hosted download location**. The runtime publishes it under \`/iaogpt-release/<sha256>\` in the IAOGPT application Kademlia DHT and on the signed federation GossipSub topic \`/iaogpt/distribution/peer-package/2.0.0\`.

Discovery is not trust. A receiving peer verifies the publisher signature, then binds the announced PeerID and Ed25519 identity to the authenticated libp2p connection before accepting a package transfer.

## Package transfer and activation

The package bytes are transferred directly between admitted peers using the native libp2p release stream (\`publish_release_bundle\`). The receiving peer:

1. verifies a locally issued, time-bounded \`release.install\` grant and the separately scoped activation/restart permissions;
2. verifies the publisher identity and required independent peer attestations;
3. validates every file path and SHA-256 digest before staging;
4. stages the release in its own durable local store;
5. switches its local active-release pointer only after a locally configured health check succeeds;
6. restores the previous pointer if health validation fails.

No remote peer can execute arbitrary code or activate a release without the receiving peer's explicit grant. Each node owns its trust store, installation grant policy, release store, supervisor and rollback state.

## Development and qualification boundary

GitHub source control and Actions may be used temporarily to review code and run reproducible tests. The \`peer-release-distribution\` workflow is CI qualification only: it does not publish GitHub Releases, upload package artifacts, or create a persistent runtime node. Its Windows build is a portability check, not a distribution authority.

\`tools/iao_peer_package_mirror.py\` is a disabled compatibility entrypoint. It performs no HTTP, GitHub, Tor, or onion downloads. Release retrieval must use authenticated peer-to-peer streams. Peer installers use `pip --no-index --find-links wheelhouse`; they never upgrade pip or fall back to PyPI.

## Security and evidence

- A valid Ed25519 signature proves which key signed an announcement; it does not by itself prove an official project identity or independent operator.
- A package digest proves byte integrity, not safety or runtime correctness.
- Distinct keys, containers, processes, or virtual machines do not establish independent failure domains.
- A CI pass does not prove that a peer is reachable, admitted, or running continuously.
- Report package publication, peer receipt, authenticated publisher connection, grant verification, durable staging, activation, health check, and rollback as separate facts.
