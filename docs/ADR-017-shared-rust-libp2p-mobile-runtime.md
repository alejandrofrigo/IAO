# ADR-017 — Rust/libp2p runtime for Android edge nodes

- **Status:** Android implementation in progress; production qualification not yet achieved.
- **Scope:** Android only. iOS is explicitly out of scope for IAOGPT mobile deployment.

## Decision

Use the official Rust libp2p implementation as the Android edge networking engine, exposed to Kotlin through UniFFI. Do not substitute HTTP/WebSocket client-server transport for P2P and do not require a central API, database, coordinator, or single bootstrap host.

Rust owns the libp2p Swarm, PeerID, Noise-authenticated connections, Kademlia provider discovery, bounded request/response shard exchange, and signed replica receipts. Android owns Keystore-protected identity storage, owner consent, visible foreground-service lifecycle, battery gates, ciphertext storage and local revocation.

## Security and resource policy

- A participant stores only opaque encrypted fragments, at most 500,000 bytes total.
- Storage consent, network-transfer consent, battery consent and any future compute consent are separate decisions.
- CPU/memory execution, inference, received-code execution and personal-data access are disabled by default.
- Peer identity is authenticated by libp2p Noise and bound to the same Ed25519 identity used for signed receipts.
- Bootstrap and relay peers are untrusted reachability/discovery hints, never admission authorities.
- Local revocation immediately disables serving and removes local ciphertext. Remote replica deletion is not claimed without signed acknowledgement from each holder.

## Implemented source components

- Rust UniFFI library and Tokio-backed libp2p Swarm with TCP, QUIC, Noise, Yamux, Identify and Ping.
- Versioned federation request/response protocol for ciphertext shard store/fetch.
- Ed25519-signed manifests and replica receipts bound to the authenticated libp2p PeerID.
- Android Keystore-wrapped Ed25519 seed, signed resource offer verifier, consent controller and foreground service.
- Per-device shard vault with 500,000-byte quota, durable writes and verified inventory scanning.
- Kademlia provider lookup and re-announcement from the durable local inventory.
- Tor v3 outbound TCP bridge through an owner-installed SOCKS5 proxy; the bridge does not silently fall back to clearnet.

## Known limitations and qualification gates

- Kademlia currently uses MemoryStore; routing/provider records are not a durable replicated DHT database. Recovery rebuilds provider advertisements from signed local inventory after bootstrap peers reconnect.
- Bootstrap peers must be supplied or discovered through a separately qualified mechanism. A cache of bootstrap addresses does not itself create a worldwide discovery network.
- Public reachability, relay reservations, AutoNAT, DCUtR hole punching, and Tor reachability must be proven on real independent networks.
- The Android foreground service and OS lifecycle need physical-device restart, battery, network-change and long-duration qualification.
- No physical Android transfer, multi-network mesh or worldwide population is accredited until signed evidence is collected.

## Required evidence

1. Android arm64 and x86_64 native builds and app unit tests pass in CI.
2. Two physical Android devices on independent networks authenticate exact PeerIDs, transfer a test ciphertext, verify a signed durable receipt, fetch and compare bytes, restart, recover and revoke.
3. At least three independently administered physical peers survive bootstrap/storage-peer loss and recover verified replicas.
4. A signed evidence bundle records software hashes, device/network class, PeerIDs, manifest/shard digests, receipts, restart and revocation results.
5. Global claims are limited to the exact measured population, duration, regions and success rate.

A source build, loopback test, onion configuration, relay code path or successful health endpoint is not proof of global decentralized production.
