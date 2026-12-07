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

The current Swarm does not yet include Kademlia/DHT or rendezvous discovery,
relay reservations, AutoNAT/DCUtR hole punching, the IAO shard-transfer
request/response protocol, or integration into the existing Android and iOS
screens. A reported listen address is local listener evidence, not proof of
public reachability or a connected peer. A phone must not be marked connected
or assimilated from this status alone.

## Build and test

```sh
cargo fmt --manifest-path mobile/rust/edge-core/Cargo.toml -- --check
cargo test --manifest-path mobile/rust/edge-core/Cargo.toml --all-targets
cargo check --manifest-path mobile/rust/edge-core/Cargo.toml --release
```
