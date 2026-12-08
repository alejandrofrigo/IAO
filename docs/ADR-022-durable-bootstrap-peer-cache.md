# ADR-022 — Durable bootstrap peer hints for Android P2P nodes

- **Status:** Implemented in source; CI and Android runtime qualification pending.
- **Date:** 2026-12-07
- **Depends on:** PR #86 (shared Rust/libp2p Android runtime), PR #90 (native P2P + Tor runtime).

## Decision

Android persists up to 32 explicitly configured bootstrap multiaddresses in the app-private files directory. On the next native Swarm start, the host replays those addresses as bootstrap hints. A newly supplied bootstrap address is validated, canonicalized, deduplicated and atomically persisted before it is queued for dialing. While running, the node retries its known bootstrap addresses every five minutes and refreshes the Kademlia bootstrap query; verified local shard provider records are re-announced every twelve hours and after peer connections.

The cache:
- stores public multiaddresses and PeerIDs only; it never stores private identity seeds or operator secrets;
- rejects addresses without a valid terminal `/p2p/<PeerID>` component;
- ignores malformed lines and bounds the cache to 32 peers;
- writes through a temporary file and syncs before atomic rename;
- is configured by the Android participation controller under the app-private files directory;
- does not grant trust or authorization. Every connection still requires the libp2p Noise handshake and PeerID authentication.

## Why this is useful

A node can recover its known bootstrap hints after an Android process restart without depending on a single hard-coded bootstrap server or a remote central database. If one hint disappears, other cached hints remain available. Owners can still pause/revoke participation locally; this cache does not enable storage or network consent by itself.

## Explicit limitations

This is a durable bootstrap-address cache, **not** a persistent Kademlia routing/record store. The current Swarm still uses Kademlia `MemoryStore`; DHT provider records and routing state are not durable across process restarts. Recovery relies on re-dialing the persisted bootstrap hints and rebuilding provider advertisements from the signed, hash-verified local shard inventory. This is a bounded recovery strategy, not proof of durable global DHT state. The cache also does not prove that any cached peer is online, publicly reachable, independently operated, or trustworthy.

No physical Android device test, Tor onion connection, independent-network mesh, or global deployment is claimed by this change. Those require signed evidence from real devices and independently administered peers.
