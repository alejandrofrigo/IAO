# IAOGPT global activation — release gate register

This register is the operational companion to [ADR-021](ADR-021-global-decentralized-activation.md). Status below reflects repository evidence inspected on 2026-12-08.

| Gate | Required proof | Current status (2026-12-08) | Blocks |
|---|---|---|---|
| Android-only scope | No iOS code/workflows in supported release dependency chain | **Open:** PR #86 still contains iOS sources and workflow; PR #90 removes those paths in its own diff but is based on PR #86 and is not merged | Android release baseline |
| Rust Android ABI | arm64-v8a and x86_64 native libraries packaged in APK | Build workflow exists; no green final-head evidence or signed release artifact verified | APK qualification |
| Consent & revocation | Owner-signed opt-in, separate resource permissions, immediate local pause/revoke and local cleanup | Source code exists in open PRs; Android lifecycle and revocation not physically verified | Device admission |
| Storage quota | Aggregate manifest + ciphertext + temporary files never exceed 500,000 bytes | Rust shard store has quota checks and tests; Android end-to-end quota tests and device evidence pending | Storage admission |
| Peer identity binding | Same Ed25519 key maps to reward node_id and libp2p PeerID; nonce-bound proof | Primitive exists in dependent draft PR #92; full issuer/transport/receipt integration pending | Receipt-backed admission |
| Native P2P transport | Authenticated peer dial, request/response, store/fetch on Android | Source exists in PR #86/#90; CI is queued/pending and physical transfer is not evidenced | Device-to-device transfer |
| Tor path | libp2p stream demonstrably traverses onion TCP path; PeerID authenticated end-to-end | Android Orbot SOCKS5 bridge and host Tor tunnel source exist; no live onion peer or independent Tor path evidence verified | Tor-qualified transport |
| Bootstrap discovery | Multiple independent, authenticated bootstrap sources; no mandatory single seed; restart and seed-loss recovery | **NO-GO:** example discovery config has libp2p disabled and an empty bootstrap list; no verified public onion/PeerID seed is configured | First public peer connection |
| DHT resilience | Provider discovery survives process restart, peer loss and bootstrap replacement | **NO-GO:** inspected Rust host instantiates Kademlia `MemoryStore`; local peer cache is not durable global DHT state | Resilient discovery |
| Distributed task scheduler | Gossip/leases/dedup/retry/result aggregation without singleton worker | Architecture specified; independent runtime and multi-peer qualification pending | Autonomous mesh tasks |
| Distributed state | Signed event/receipt replication and conflict resolution without global DB | Partial local registries; multi-peer anti-entropy not accredited | Central-service independence |
| Multi-peer execution | At least three independent peers, two independent model-capable peers, signed result provenance | No qualifying evidence supplied/verified | Federation claim |
| Physical Android test | Two owner-consented Android devices on independent networks, real fetch/hash/receipt/revoke | Not evidenced | Android beta |
| Independent mesh | Three independent operators/network paths; seed/provider outage recovery | Not evidenced | Public beta |
| Signed release | Reproducible owner-signed APK/AAB, hashes and upgrade/revocation process | Workflow exists; owner-managed signing credentials and signed artifact not verified | Distribution |
| Global rollout | Measured consented active nodes by region/network and sustained reliability | Not started/accredited | Worldwide claim |

## CI snapshot

- Main commit `7cb226306a22af499f78c5374af202413b7eb4b0`: IAO CI, quality gate, container qualification are queued; mobile browser integration and Pages are pending.
- PR #86 head `7b10b4d0a9c9986717c02461c23059cc9115b30c`: Android/Rust/quality/container checks queued or pending; cancelled deployment workflows are not production evidence.
- PR #95 head `7e96ff1e1ce5ef1d6ecdd5e241925fd0d8255fa1`: CI, Android, Rust, Tor and quality checks queued or pending.
- PR #90 head `b34cf45c4a3bc47750f897a9f03e3c518a`: no completed qualifying workflow run was returned for the head during this inspection.

## Operational rule

A gate changes to PASS only when its evidence bundle is attached to the release/qualification record. Source code, an open PR, a queued workflow, a passing unit test, or a successful localhost request is not sufficient evidence for physical or global claims.

## Current PR dependency review

- PR #86: Rust/mobile runtime; its branch still contains iOS sources/workflow, conflicting with the Android-only release scope.
- PR #90: native Android P2P/Tor runtime; deletes the iOS paths and `render.yaml` in its diff, but depends on PR #86 and is not merged.
- PR #95: local bootstrap peer cache/recovery; depends on the PR #90 branch and does not replace a durable global DHT.
- PR #91: Android participant reward ledger; open draft; credits are not funded or redeemable.
- PR #92: Ed25519-to-PeerID binding; open draft and dependent on PR #91.
- PR #93: this activation register; documentation only, not runtime activation.

Do not merge this dependency chain as one "production" event. Resolve and qualify each layer in order. Never describe a cached local peer, configured example, simulated test or source-code implementation as a live independent node.
