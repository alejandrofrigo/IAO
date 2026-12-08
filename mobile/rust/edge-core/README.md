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
and a shard-transfer request/response protocol. Provider records use an
in-memory Kademlia store and are not durable global DHT state. No verified
public bootstrap list or rendezvous deployment is configured; relay/AutoNAT/
DCUtR behaviours do not prove independent-network reachability. The persistent
Android foreground-service lifecycle is tracked in dependent PR #89; iOS still
lacks a persistent background node lifecycle. A reported listen address is
local listener evidence, not proof of public reachability or a connected peer.
A phone must not be marked connected or assimilated from this status alone.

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
- Shard writes use unique process-wide serialization for quota accounting, crash-leftover temporary-file cleanup, and owner-only Unix directory/file permissions.
- Verified local shards are announced as Kademlia providers after storage enablement and after peer reconnect; provider queries return PeerIDs and actual fetch reauthenticates the peer and rechecks the ciphertext digest.
- Mobile signed offers require a non-zero bandwidth grant for network use and a separate battery opt-in. The bandwidth value is declared in the signed offer, not yet enforced as a transport-level rate limit.
- `edge.shard.fetch` retrieves the stored opaque ciphertext and checks it against the persisted manifest digest and length. It never decrypts or executes content.
- The UniFFI host exposes outbound store/fetch operations; Android's transport wrapper exposes those operations and explicit storage enable/disable.
- A two-Swarm TCP loopback integration test exercises authenticated connection, remote store, signed receipt verification and remote fetch. CI must pass this test before the implementation is treated as qualified.
- These handlers are an interoperability implementation under CI validation. No real peer-to-peer phone transfer or NAT traversal is claimed yet; discovery, relay, hole punching, background scheduling, and remote lease revocation remain separate work.


## Decentralized DHT bootstrap

The native Rust Swarm includes libp2p Kademlia and accepts an explicit bootstrap multiaddress containing a peer ID. It adds that peer to the routing table and starts DHT bootstrap. Android exposes this operation. The runtime can publish/query provider records for verified local shards, but Kademlia uses MemoryStore: records disappear when peers restart and are republished only by peers that reconnect. No verified public bootstrap addresses are currently configured, and no global rendezvous/relay mesh is accredited.
