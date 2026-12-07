# ADR-017: Shared Rust libp2p runtime for Android and iOS

Status: accepted implementation direction; no mobile host is connected yet.

Supersedes the platform-library selection in ADR-012. ADR-012's protocol requirements and verification gates remain in force unless explicitly refined below.

## Decision

Use the official `libp2p/rust-libp2p` implementation as the shared native networking engine for Android and iOS. Expose a narrow, asynchronous C ABI / UniFFI boundary to Kotlin and Swift. Do not build two independent networking stacks and do not silently substitute HTTP/WebSocket client-server transport for P2P.

Rationale:

- Rust libp2p is the canonical implementation maintained in the libp2p project and includes maintained protocol crates for TCP, QUIC, Noise, relay v2, DCUtR hole punching, AutoNAT, Kademlia, rendezvous, identify, request-response and connection management.
- The official JVM implementation's own compatibility table still lists key mobile connectivity components such as relay v2, AutoNAT and WebSocket as prototype/beta, hole punching and Kademlia as not implemented, and says the maintainers are unaware of production Android use.
- The official Swift libp2p project still explicitly warns against experimental/production use before 1.0; its documented transport and discovery gaps do not establish the full mobile NAT-traversal path required here.
- One shared Rust implementation gives Android, iOS and the existing Python federation node a single libp2p wire implementation to qualify, while Kotlin and Swift retain ownership of OS lifecycle, notifications, secure key storage and user consent.

## Runtime boundary

The Rust runtime owns:

- libp2p host lifecycle, PeerID and authenticated encrypted connections;
- protocol negotiation for `/iao/federation/1.0.0`;
- peer discovery, address reachability, relay reservations and direct-connection upgrade;
- bounded request/response transport for signed admission, encrypted shard store/fetch and receipts;
- connection/resource limits, cancellation, reconnect and structured evidence events.

The native platform apps own:

- Android Keystore / Apple Keychain identity-seed protection and owner consent UI;
- OS-specific network availability, foreground/background scheduling and user-visible pause/revoke;
- the hard storage quota and ciphertext-only vault;
- explicit lifecycle calls into the Rust runtime.

The FFI surface must be narrow and versioned. It must not expose raw private keys to Kotlin/Swift, arbitrary filesystem access, arbitrary code execution, or unrestricted shell/network capabilities. The Rust runtime receives only the minimum identity material needed for the libp2p host, with platform-backed key signing preferred where supported. Any seed export/import needed by a libp2p identity adapter must remain inside a reviewed secure boundary and must never be logged.

## Decentralization and trust

- No central enrollment service, mandatory coordinator, cloud database or single bootstrap host is introduced.
- Bootstrap and relay peers are replaceable, independently operated peers. They provide reachability/discovery assistance, not admission authority or truth.
- Peer trust derives from authenticated libp2p identity, signed owner consent, signed admission/replica receipts, leases and local policy—not from a URL, IP address, relay, rendezvous server or bootstrap list.
- DHT/rendezvous records are untrusted hints and must be verified against cryptographic identity and protocol evidence.
- Relay usage is bounded by bytes, sessions and lease time. A peer can use another volunteer peer as relay; no single relay is mandatory.
- The mobile storage profile remains storage-only: at most 500,000 bytes per device, opaque ciphertext only, no received-code execution, no private-data access, and zero compute permission by default.

## Implementation sequence

1. Add a shared Rust workspace crate with a pinned libp2p release, a versioned UniFFI boundary and deterministic protocol tests.
2. Build the Rust library for Android ABIs and iOS device/simulator targets in CI; generate and compile Kotlin/Swift bindings.
3. Implement a minimal native host with Noise, TCP/QUIC where supported, identify, ping and `/iao/federation/1.0.0`; bind the authenticated PeerID to the existing Ed25519 admission identity.
4. Add relay v2 client/server behavior, AutoNAT, DCUtR and decentralized discovery. Fail closed if a platform build lacks a required capability; never report connected when only discovery succeeded.
5. Wire Android and iOS app lifecycle to the Rust host, then run real device-to-device store/fetch/receipt tests across independent networks.
6. Only after cross-platform physical-device qualification, enable automatic shard exchange for opted-in devices.

## Implementation progress (2026-12-07)

- Implemented the shared Rust crate with UniFFI proc-macro exports for framing, storage quota, node lifecycle and status.
- Implemented a real Tokio-backed libp2p Swarm with TCP/Noise/Yamux and QUIC, Identify and Ping, multiaddress dialing, clean stop/join, and a stable PeerID derived from the owner's Ed25519 seed.
- CI now runs Rust formatting, unit tests, release checks, builds the host library, generates Kotlin and Swift UniFFI source bindings, and publishes those generated sources as a workflow artifact.
- The Kotlin and Swift application targets do not yet load the generated bindings or a platform-native Rust binary. Cross-compilation, application linking, relay/discovery/NAT traversal and physical-device transfer remain open gates.
- The current UniFFI constructor accepts a 32-byte seed in process memory. Platform Keystore/Keychain-backed signing without exposing/exporting the seed remains a required security hardening step before production use.

## Required CI and device gates

- Pin Rust toolchain, libp2p and UniFFI versions; commit Cargo.lock.
- Compile and test host-native Rust code.
- Cross-compile Android `arm64-v8a` and `x86_64` plus iOS `arm64` and simulator `arm64` (and simulator x86_64 if the supported Xcode toolchain permits it).
- Compile generated Kotlin and Swift bindings in the existing Android and iOS workflows.
- Test cancellation, lifecycle restart, network changes, bounded queues, malformed frames, identity mismatch, signed offer/revocation/receipt interoperability and quota enforcement.
- Physical device matrix: Android↔Android, iOS↔iOS and Android↔iOS across Wi-Fi and cellular on different carrier networks; verify relay fallback and DCUtR where network conditions permit.
- A successful build, a local loopback test, a rendezvous record, or a relay connection alone is not proof of global mobile connectivity or stored replicas.

## Evidence boundary

This ADR selects the shared implementation direction; it does not add a libp2p host, does not deliver shards to phones and does not activate a global network. Production status requires the implementation and physical-device gates above.

## Signed replica receipt verification and seed handling (2026-12-07)

- Added shared Rust UniFFI verification for the existing Python replica receipt schema and `IAOGPT_EDGE_REPLICA_RECEIPT_V1\0` domain separator. The verifier binds the receipt to the authenticated peer public key and expected manifest, shard index, ciphertext digest and full peer node ID.
- Added an iOS CryptoKit implementation and cross-platform fixture test for the same signed receipt contract.
- Android exposes the shared Rust verifier from its native transport wrapper.
- Rust identity seed copies are held in zeroizing buffers and wiped after libp2p identity derivation.
- These are verification and hardening components, not yet an end-to-end mobile shard transfer. The Swarm still lacks the edge store/fetch stream handler and discovery/relay/NAT traversal integration.


## Native shard exchange implementation (2026-12-07)

The shared Rust Swarm now has a custom request-response codec on `/iao/federation/1.0.0`, deliberately using the existing Python federation four-byte big-endian JSON framing so both runtimes can interoperate without a central gateway. The host implements inbound store/fetch, outbound store/fetch calls, a durable ciphertext-only store, signed-manifest verification against an owner-pinned publisher key, a strict local 500,000-byte consent quota, hash verification, and Ed25519 receipts. Storage is disabled until explicitly enabled by the device owner.

This is still not an end-to-end production proof: CI must pass, Android/iOS bindings must be wired and built, and a real two-device test must prove handshake, store, signed receipt verification and fetch on separate networks. DHT/rendezvous, relay v2, AutoNAT/hole punching, mobile background lifecycle and signed lease exchange remain outstanding.


## DHT bootstrap progress (2026-12-07)

- Enabled libp2p Kademlia in the shared Swarm with an in-memory routing store.
- Added an explicit owner/operator-supplied bootstrap peer multiaddress API. The peer address is added to the Kademlia routing table and triggers DHT bootstrap; no mandatory central rendezvous service is introduced.
- Android exposes the bootstrap operation through the Rust transport wrapper.
- This is a DHT bootstrap primitive, not yet full provider discovery or a resilient bootstrap mesh. A network needs reachable, independently operated peers supplied through trusted configuration; discovery results and replication must still be authenticated and receipt-verified.


## Restart-safe provider recovery hardening (2026-12-07)

- The mobile Rust shard store now scans its persisted manifest inventory after reconnecting to the libp2p network and re-announces only locally present shards whose ciphertext digest and byte length still match.
- Before re-announcement, the inventory check recomputes the manifest identifier, enforces the encrypted-shard schema and storage-only policy flags, checks the owner-pinned publisher key, and verifies the Ed25519 manifest signature using the same domain separator as the store path.
- Kademlia provider records remain in a MemoryStore. Recovery is therefore performed by the node re-announcing its verified local inventory after it reconnects; this is not durable global DHT state and depends on reaching peers.
- Regression coverage now includes reopening the local store and rejecting a tampered signed manifest. CI for this exact revision remains pending; no mobile device or independent-network test is claimed.
