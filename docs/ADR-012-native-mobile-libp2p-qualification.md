# ADR-012: Native mobile libp2p transport qualification and global connectivity gates

Status: accepted engineering decision; native mobile P2P is not yet qualified for production.

## Decision

IAOGPT will use the libp2p wire protocol and native platform implementations rather than inventing a proprietary P2P transport or silently falling back to a central HTTP service.

- Android candidate: the official `libp2p/jvm-libp2p` Kotlin/JVM implementation.
- iOS candidate: the official `swift-libp2p/swift-libp2p` Swift implementation.
- Server/edge interoperability target: the repository's `/iao/federation/1.0.0` protocol in `omega/libp2p_federation.py`, including mutual Ed25519 identity binding, signed consent offers, `edge.shard.store`, `edge.shard.fetch`, and signed replica receipts.

Both mobile implementations must speak the same four-byte big-endian length-prefixed canonical UTF-8 JSON application frames and the exact protocol message schemas. Platform transports must not reinterpret shard bytes; the client stores only ciphertext.

## Upstream capability qualification

The official JVM implementation documents TCP as implemented, Noise as implemented, mplex as implemented, but QUIC/WebSocket, circuit relay v2, AutoNAT, hole punching, rendezvous, and Kademlia DHT as prototype, incomplete, or not implemented. Its own README says Android compatibility was considered but the maintainers were not aware of production use.

The official Swift implementation describes itself as work in progress and advises against production use before 1.0. Its documented transport table lists TCP and WebSocket as working, UDP as partial, and QUIC, WebRTC, HTTP/2 as not implemented. Its current package manifest requires Swift tools 6.1.

These are not acceptable foundations for claiming reliable, worldwide mobile connectivity behind arbitrary carrier NATs, restrictive firewalls, suspended background apps, and changing radio networks. A direct TCP dial between publicly reachable peers is not equivalent to global mobile connectivity.

## Required transport architecture

1. A native libp2p host per platform, with persistent device identity stored in Android Keystore / Apple Keychain (Secure Enclave where supported).
2. Noise or TLS-secured libp2p transport; no plaintext or custom unauthenticated socket fallback.
3. Protocol negotiation for `/iao/federation/1.0.0`.
4. Mutual challenge-response Ed25519 attestation bound to the authenticated libp2p PeerID; a self-declared public key alone is not trust.
5. Signed, expiring, storage-only resource offer with the 500,000-byte device ceiling and explicit owner activation.
6. Bounded `edge.shard.store` / `edge.shard.fetch` requests, manifest verification, ciphertext digest validation, quota enforcement, and signed receipts.
7. Decentralized discovery and connectivity for mobile peers: DHT/rendezvous or equivalent peer routing, relay v2, AutoNAT, hole punching, reconnect and address revalidation. Bootstrap peers may assist discovery/relay but must not be trusted as an authority or sole source of truth.
8. Background execution must respect OS scheduling and user policy; the node is best-effort while mobile OS backgrounding applies.
9. No code execution, no plaintext shard decryption, no access to personal files, and no CPU compute for the storage-only profile.

## Mandatory verification gates

- Compile the actual Android app against a pinned JVM libp2p release and the actual iOS app against a pinned Swift libp2p release; dependency resolution alone is not a pass.
- Two Android physical devices exchange a shard over different networks, then fetch and verify it after reconnect.
- Two iOS physical devices do the same.
- Android-to-iOS and both mobile platforms-to-Python-node interoperability for identity handshake, admission, store, signed receipt, fetch, digest, and quota rejection.
- Repeat over Wi-Fi, cellular, carrier NAT, IPv4/IPv6, address changes, app restart, background suspension, packet loss, and peer churn.
- Demonstrate relay/hole-punch behavior for peers that cannot accept inbound TCP. Direct-dial success alone is insufficient.
- Prove a device never exceeds 500,000 bytes including temporary files, metadata, manifests, and ciphertext.
- Publish reproducible test artifacts with platform/OS/device/network details, peer IDs, handshake transcript hashes, shard digest, receipt signature verification, and test timestamps. Never publish private keys or personal data.
- Run a geographically distributed test with independently operated peers in multiple regions before making any worldwide availability claim.

## Current repository status

The current Android app has a frame codec and encrypted quota vault, but `EdgeNodeWorker` deliberately does not start a transport and `EdgeP2PTransport` is only an interface. The iOS package has the matching frame codec and vault, but `EdgeP2PTransport` is only a protocol and the project is not yet a signed installable iOS app. Neither mobile target currently has an operational native libp2p host, mobile discovery, relay/hole-punch support, or verified device-to-device transfer.

Therefore this ADR closes the architecture decision and defines testable acceptance criteria. It does **not** close the implementation, and no global/mobile deployment is claimed.
