# ADR-023 — Android app-private bootstrap peer recovery

- **Status:** Implemented in Android source; Android CI and physical-device qualification pending.
- **Date:** 2026-12-08
- **Depends on:** PR #86 (shared Rust/libp2p Android runtime), PR #90 (native P2P and Tor bridge), PR #98 (self-certifying peer admission).

## Decision

The Android foreground service configures a cache path inside the app-private files directory. The Rust libp2p host persists up to 32 explicitly dialed, direct bootstrap multiaddresses there. On the next explicit node start, it reloads and replays those hints; it retries known peers every five minutes and refreshes the Kademlia bootstrap query. The Rust host validates each multiaddress and authenticates connections using the libp2p transport handshake and PeerID.

The cache:
- contains public multiaddresses and PeerIDs only; it never stores private identity seeds, owner offers, or operator secrets;
- learns additional peer addresses from libp2p Identify messages received over an authenticated connection, binds each address to the transport-authenticated PeerID, rejects mismatched PeerIDs and local/private address ranges, and persists only within the same 32-entry cap;
- is bounded to 32 entries and 512 characters per address;
- deduplicates entries and writes through a temporary file followed by file sync and rename;
- ignores malformed cache lines during replay; the Rust host remains the authoritative multiaddress validator;
- is configured by the Android foreground service before any node start;
- is written by the Rust host using a temporary file, file sync and rename;
- triggers a re-announcement every twelve hours of locally stored shards only after their ciphertext inventory is re-verified against the signed manifest;
- stores only direct owner-initiated bootstrap dials. Tor's ephemeral loopback bridge uses `dial()`, not `bootstrapPeer()`. The Rust cache also rejects loopback and localhost addresses as a second safety barrier and ignores any such legacy entries.

A cached address is an untrusted discovery hint, not a trust decision or capability grant. Every peer must still pass authenticated libp2p transport and the protocol's self-certifying challenge-response. Network-only participation remains foreground, owner-initiated and non-sticky when storage consent is absent.

## Explicit limitations

This is a durable bootstrap-hint cache, not a persistent Kademlia routing or provider-record store. The current Rust Swarm uses Kademlia `MemoryStore`; DHT state is not durable across process restarts. Re-announcement rebuilds provider hints from locally verified shards but does not persist global DHT records. Reconnection depends on the cached addresses being reachable and on the remote peers being online. The cache does not prove that any peer is independently operated, publicly reachable, or trustworthy. Identify-derived hints improve restart recovery but do not make Kademlia routing/provider records durable; the DHT still uses MemoryStore and must rebuild provider hints from verified local shard inventory.

No physical Android device test, Tor onion connection, independent-network mesh, signed APK, or worldwide deployment is claimed. Those require successful CI, a signed release artifact, and evidence from independently administered Android devices and networks.