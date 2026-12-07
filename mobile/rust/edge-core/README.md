# IAOGPT shared mobile edge core

This Rust crate is the first shared Android/iOS FFI slice selected by ADR-017.
It exposes the exact four-byte big-endian JSON frame codec and the storage
reservation policy through UniFFI so the two native clients can converge on
one protocol implementation.

## Current scope

- UniFFI-exported frame encode/decode with strict length, UTF-8 and JSON-object checks.
- Shared 500,000-byte device-wide storage ceiling and signed-offer ceiling enforcement.
- Deterministic unit tests for framing and quota boundaries.

## Not a P2P host yet

This crate does not yet create a libp2p Swarm, discover peers, negotiate
`/iao/federation/1.0.0`, reserve relays, perform AutoNAT/DCUtR, or transfer
shards. It must not be used to mark a phone as connected or assimilated.
The next implementation step is the Rust libp2p host and its asynchronous
UniFFI lifecycle API, followed by platform cross-compilation and real-device
interop tests.

Run tests with `cargo test --manifest-path mobile/rust/edge-core/Cargo.toml`.
