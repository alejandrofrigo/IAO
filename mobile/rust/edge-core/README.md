# IAOGPT shared mobile edge core

This Rust crate is the shared Android/iOS edge runtime selected by ADR-017.
UniFFI exposes the common protocol and node lifecycle to Kotlin and Swift.

## Implemented

- Four-byte big-endian JSON frame codec with strict size, UTF-8 and object validation.
- Shared 500,000-byte device-wide storage ceiling and signed-offer ceiling enforcement.
- Real libp2p `Swarm` lifecycle on a dedicated Tokio runtime thread.
- TCP transport secured with Noise and multiplexed with Yamux.
- QUIC transport enabled as an alternative encrypted transport.
- Reuse the owner's existing 32-byte Ed25519 seed so the libp2p PeerId is cryptographically bound to the signed storage offer.
- Identify and Ping behaviours, peer identity reporting, multiaddress dialing, and clean stop/join.
- Unit tests for framing, quota boundaries and Swarm start/stop lifecycle.
- CI generation of Kotlin and Swift UniFFI bindings, with downloadable artifacts.
- Android `arm64-v8a` / `x86_64` and iOS device / simulator cross-build jobs.

## Explicitly not yet implemented

The current Swarm includes Kademlia bootstrap, provider-record publish/query,
and a shard-transfer request/response protocol. Kademlia routing/provider cache
is deliberately reconstructible rather than treated as the source of truth:
verified encrypted shard bytes and signed manifests are stored atomically in
each consenting node's local ShardStore, while authenticated bootstrap hints
are cached locally. After restart or reconnection, the node revalidates its
signed inventory and republishes provider announcements. Provider records are
bounded leases (7-day TTL, 24-hour republication); ordinary value records use
the same bounded TTL with 12-hour replication and 24-hour republication.
This avoids a mandatory central database or rendezvous service. It does not
make volatile Kademlia routing/provider entries permanent, nor does it provide
a globally durable DHT by itself: availability still requires independent peers
to retain replicas and reachable peers to rebuild the routing mesh.
Rendezvous discovery and verified public bootstrap infrastructure are not yet
deployed; relay/AutoNAT/DCUtR behaviours are present but independent-network
reachability is not qualified. Android has a foreground service with an owner-signed consent and battery
floor; iOS still lacks a persistent background node lifecycle. A reported listen address is local listener evidence, not proof of
public reachability or a connected peer. A phone must not be marked connected
or assimilated from this status alone.

## Build and test

```sh
cargo fmt --manifest-path mobile/rust/edge-core/Cargo.toml -- --check
cargo test --manifest-path mobile/rust/edge-core/Cargo.toml --all-targets
cargo check --manifest-path mobile/rust/edge-core/Cargo.toml --release
```


## Signed replica receipt verification

The shared UniFFI API now verifies the Ed25519 receipt emitted by
`omega.edge_replication.create_replica_receipt`. Verification pins the public
key obtained from the authenticated libp2p peer attestation and checks the
manifest ID, shard index, ciphertext SHA-256, full node ID, schema and signature.
Android exposes this verifier through its Rust transport adapter; iOS includes
an independently tested CryptoKit verifier with the same canonical JSON and
domain separator. A valid receipt is evidence for one peer and one ciphertext
replica only; it is not evidence of global replication or network-wide health.

The Rust host zeroizes temporary Ed25519 seed copies after identity derivation
and stores its long-lived seed in a zeroizing container. Platform identity
stores remain responsible for protecting the source seed with Keystore or
Keychain.


## Native shard exchange protocol (implementation in progress)

- The Rust Swarm now advertises `/iao/federation/1.0.0` as a libp2p request-response protocol and uses the same four-byte big-endian JSON framing as the Python federation stream.
- Inbound `edge.shard.store` is disabled by default. It requires explicit local storage enablement, an owner-selected storage directory, a quota no greater than 500,000 bytes, and a pinned manifest publisher key.
- The receiver verifies the signed AES-256-GCM manifest and its no-code/no-private-data policy, checks ciphertext length and SHA-256, writes atomically under a serialized 500,000-byte quota, persists manifest metadata, and returns a peer-signed Ed25519 replica receipt.
- Verified local shards are announced as Kademlia providers after storage opt-in, after an existing peer connection, and after restart recovery. Provider queries return PeerIDs; actual fetch still reauthenticates the peer and validates ciphertext digest/length.
- The storage writer uses atomic temporary files, crash-leftover cleanup, process-wide write serialization, and owner-only Unix directory/file permissions.
- `edge.shard.fetch` retrieves the stored opaque ciphertext and checks it against the persisted manifest digest and length. It never decrypts or executes content.
- The UniFFI host exposes outbound store/fetch operations; Android's transport wrapper exposes those operations and explicit storage enable/disable.
- A two-Swarm TCP loopback integration test exercises authenticated connection, remote store, signed receipt verification and remote fetch. CI must pass this test before the implementation is treated as qualified.
- These handlers are an interoperability implementation under CI validation. No real peer-to-peer phone transfer or NAT traversal is claimed yet; discovery, relay, hole punching, background scheduling, and remote lease revocation remain separate work.


## Decentralized DHT bootstrap

The native Rust Swarm includes libp2p Kademlia and accepts an explicit bootstrap multiaddress containing a peer ID. It adds that peer to the routing table and starts DHT bootstrap. Android exposes this operation. Kademlia now uses a per-node crash-safe RecordStore persisted under the app-private state directory on Android and the configured state directory for standalone nodes. It stores regular records and provider leases, validates key/value/PeerID/multiaddress fields on recovery, expires stale entries, and enforces bounded entry, fan-out, value and total-snapshot limits. Updates are written to a mode-0600 temporary file, fsynced, and atomically renamed. The local store is authoritative only for that node; Kademlia re-replication and republication exchange records with independent peers and do not rely on a central database or rendezvous service. The DHT routing table itself is reconstructed from authenticated bootstrap hints and peer discovery after restart. No verified public bootstrap list is currently configured, and no global rendezvous/relay mesh is accredited.

## Standalone server node daemon

The package now also builds the `iaogpt-edge-node` executable for a long-running
server/VPS storage peer. It uses the same Rust Swarm and shard protocol as the
mobile runtime. Stable TCP/QUIC listener multiaddresses can be configured with
`IAO_P2P_TCP_LISTEN` and `IAO_P2P_QUIC_LISTEN`; mobile defaults remain ephemeral.

The daemon requires an externally provisioned 32-byte Ed25519 seed in
`IAO_NODE_IDENTITY_SEED_HEX`. It never generates or logs the seed. Opening
public TCP/QUIC listeners requires the separate operator permission
`IAO_EDGE_NETWORK_CONSENT=true`; inbound storage additionally requires
`IAO_EDGE_STORAGE_CONSENT=true`, a trusted publisher key, and a quota between
1 and 500,000 bytes. It provides HTTP liveness/readiness/identity endpoints on
`PORT`.

Build its container from the repository root with
`docker build -f mobile/rust/edge-core/Dockerfile.node .`. The host must expose
the libp2p TCP and UDP ports and mount persistent storage. A managed HTTP-only web-service deployment path is not qualified for raw
libp2p ingress; do not count it as a P2P node. See
[ADR-019](../../../docs/ADR-019-standalone-p2p-node-runtime.md).

Mobile owner-signed offers require an independent non-zero
`bandwidth_bps` grant for network traffic and a separate
`battery_opt_in=true` grant. Android pauses the foreground node automatically
below the signed battery threshold and resumes it when the threshold is met.
The declared bandwidth value is not yet a transport-level rate limiter; no
strict traffic ceiling is claimed. CPU and memory grants remain zero.

The daemon source is not an external deployment. A real network claim still
requires two independently hosted nodes, authenticated PeerIDs, successful
ciphertext store/fetch with a verified signed receipt, restart recovery, and
revocation evidence.
