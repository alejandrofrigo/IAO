# IAOGPT global activation — release gate register

This register is the operational companion to [ADR-021](ADR-021-global-decentralized-activation.md).

| Gate | Required proof | Current status (2026-12-07) | Blocks |
|---|---|---|---|
| Android-only scope | No iOS code/workflows in supported release dependency chain | **Open:** PR #86 contains iOS files and workflow | Android release baseline |
| Rust Android ABI | arm64-v8a and x86_64 native libraries packaged in APK | CI workflow exists; final green evidence not verified here | APK qualification |
| Consent & revocation | Owner-signed opt-in, separate resource permissions, immediate local pause/revoke and local cleanup | Code present in open PRs; device lifecycle not physically verified | Device admission |
| Storage quota | Aggregate manifest + ciphertext + temporary files never exceed 500,000 bytes | Rust shard store enforces configured quota; Android end-to-end quota tests pending | Storage admission |
| Peer identity binding | Same Ed25519 key maps to reward node_id and libp2p PeerID; nonce-bound proof | Protocol primitive in dependent draft PR #92; backend/app integration pending | Receipt-backed admission |
| Native P2P transport | Authenticated peer dial, request/response, store/fetch on Android | Source exists in PR #86/#90; CI and physical evidence pending | Device-to-device transfer |
| Tor path | libp2p stream demonstrably traverses onion TCP path; PeerID authenticated end-to-end | Tor bridge/config source exists; independent path evidence pending | Tor-qualified transport |
| DHT resilience | Multiple independent bootstrap peers; provider discovery survives loss/restart | Kademlia uses in-memory store in inspected Rust host; durable recovery/mesh qualification pending | Resilient discovery |
| Distributed task scheduler | Gossip/leases/dedup/retry/result aggregation without singleton worker | Architecture specified; independent runtime qualification pending | Autonomous mesh tasks |
| Distributed state | Signed event/receipt replication and conflict resolution without global DB | Partial local registries; multi-peer anti-entropy not accredited | Central-service independence |
| Multi-peer execution | At least three independent peers, two independent model-capable peers, signed result provenance | No qualifying evidence supplied/verified | Federation claim |
| Physical Android test | Two owner-consented Android devices on independent networks, real fetch/hash/receipt/revoke | Not evidenced | Android beta |
| Independent mesh | Three independent operators/network paths; seed/provider outage recovery | Not evidenced | Public beta |
| Signed release | Reproducible owner-signed APK/AAB, hashes and upgrade/revocation process | Workflow exists; signed release not evidenced | Distribution |
| Global rollout | Measured consented active nodes by region/network and sustained reliability | Not started/accredited | Worldwide claim |

## Operational rule

A gate changes to PASS only when its evidence bundle is attached to the release/qualification record. Source code, an open PR, a queued workflow, a passing unit test, or a successful localhost request is not sufficient evidence for physical or global claims.

## Current PR dependency review

- PR #86: Rust/mobile runtime; contains iOS scope that conflicts with the Android-only rollout.
- PR #90: standalone P2P/Tor runtime; depends on PR #86.
- PR #91: Android participant reward ledger; open draft.
- PR #92: Ed25519-to-PeerID binding; depends on PR #91.
- PR #75 and #79: federation discovery and bootstrap resilience; must be qualified with the same runtime.
- PR #78: decentralized architecture invariants; target architecture only.

Do not merge this dependency chain as one "production" event. Merge and qualify each layer in order.
