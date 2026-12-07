# ADR-021 — IAOGPT global decentralized activation and rollout

- **Status:** Target architecture and release gates defined; worldwide activation is not yet accredited.
- **Date:** 2026-12-07
- **Mobile scope:** Android only. iOS is out of scope for this program.
- **Supersedes:** Any deployment plan that treats a single hosted API, Render service, cloud worker, database, bootstrap peer, or model provider as mandatory.

## 1. Objective

Operate IAOGPT as a federation of independently administered peers. A peer can discover, authenticate, exchange bounded capabilities, store/retrieve encrypted shards, route bounded tasks, and recover after peer loss without a mandatory central control plane.

The public chat and any HTTP/API gateway are replaceable clients/access points. They are not the source of truth, global scheduler, identity authority, or required execution point.

Worldwide activation means progressively qualifying independent peers and networks with reproducible evidence. It does not mean automatically enrolling every Internet-connected Android device.

## 2. Non-negotiable invariants

1. **No mandatory central service:** no single API, database, worker, cloud account, company, bootstrap peer, or provider is required for peer-to-peer operation.
2. **Android-only mobile participation:** the supported mobile client in this rollout is Android. Do not expand or merge iOS work into the Android delivery path.
3. **Explicit owner consent:** network participation and encrypted storage require affirmative owner action. Consent is revocable locally without waiting for a coordinator.
4. **Storage ceiling:** no Android participant stores more than 500,000 bytes of IAOGPT encrypted fragments. Quota enforcement must include manifests, temporary files, and all stored fragments.
5. **No execution of received fragments:** received data is opaque ciphertext. No remote code execution, no decryption by storage-only peers, and no access to personal files or sensors.
6. **Separate resource permissions:** storage, network transfer, background operation, battery use, CPU/inference, and any other resource use are separate opt-ins. CPU/inference and remote execution remain disabled by default.
7. **Cryptographic identity:** discovery records are untrusted. A peer is eligible only after authenticated libp2p transport, Ed25519 application identity proof, binding of both identities, freshness, signed capability/consent, and revocation checks.
8. **No single bootstrap authority:** several independently operated bootstrap hints, peer exchange, and a persisted local peer cache are required. Bootstrap peers are replaceable hints, not trust roots.
9. **Distributed task execution:** task publication, leases, deduplication, retries, result aggregation, and provenance must be peer-to-peer. A dedicated worker may be an optional peer, never a singleton scheduler.
10. **Distributed state:** membership, revocations, task receipts, and replica metadata require signed replication, versioning, conflict handling, retention, and recovery. Local SQLite is a peer-local store, not global truth.
11. **Transport plurality:** native libp2p TCP/QUIC and Tor/onion reachability may coexist. Tor onion services are TCP streams; they do not carry QUIC/UDP. A Tor HTTP sidecar is not evidence that the libp2p stream uses Tor.
12. **Human authorization:** privileged operator actions require the authorized device/operator cryptographic chain. IP, URL, browser, or user-agent alone never grants authority.
13. **Auditable claims:** code present, CI green, local loopback, two physical devices, independent networks, and global population are different evidence levels. Never promote one level into another.

## 3. Logical topology

Each independently operated peer contains only the roles its owner chooses to enable:

- **Identity & policy:** local Ed25519 identity, signed consent, resource limits, revocation state.
- **P2P transport:** Rust/libp2p Swarm, Noise authentication, Identify/Ping, request-response protocol, optional relay/NAT traversal and optional Tor TCP path.
- **Discovery:** Kademlia DHT and multiple replaceable bootstrap hints; DHT results are candidates only.
- **Encrypted shard store:** atomic ciphertext-only writes, bounded quota, manifest signature and digest verification, local inventory, signed receipts.
- **Task agent:** optional capability handler, bounded task leases, stable task IDs, deduplication, retry and signed result.
- **State exchange:** signed event/receipt replication and anti-entropy between peers.
- **Optional adapters:** OpenAI/Gemini or other model APIs may be called by an opted-in peer; they are replaceable providers, not federation authorities.
- **Optional public UI:** browser/mobile chat forwards authorized requests into the mesh. It may be offline without stopping peer-to-peer execution.

A node is not globally authoritative because it hosts more roles, has more storage, or is an initial bootstrap peer.

## 4. Peer lifecycle

`DISCOVERED_UNVERIFIED` → `TRANSPORT_AUTHENTICATED` → `APPLICATION_IDENTITY_BOUND` → `CONSENT_VERIFIED` → `CAPABILITIES_NEGOTIATED` → `ELIGIBLE` → `LEASED/ACTIVE`.

Any invalid signature, identity mismatch, expired offer, replay, policy violation, missed lease renewal, quota breach, or revocation returns the peer to an ineligible state. A DHT advertisement never directly creates an active node.

For Android storage-only participants, an assignment must be bound to the exact authenticated PeerID. A verifier must fetch the exact ciphertext from that peer, verify its digest and byte count, then sign an attestation. Reward issuance is downstream of that proof and must not be used as evidence that the underlying P2P transfer happened.

## 5. Failure and recovery model

- Peer loss: reroute task leases and reconstruct shard redundancy from verified replicas.
- Bootstrap loss: existing peers continue from cached peers and exchange new peer hints; new isolated peers may use any remaining independent bootstrap or invitation.
- DHT loss/reset: reconstruct provider announcements from verified local inventory; no DHT record is trusted without a live peer fetch.
- Network partition: retain signed local events; merge by event identity/version with deterministic conflict handling after reconnection.
- Malicious peer: reject invalid identity bindings, capabilities, consent, stale challenges, replayed receipts, and mismatched ciphertext.
- Sybil/eclipse pressure: require diversity across independent keys, operators, network paths, and corroborating peers; do not treat peer count as independent population without evidence.
- Model-provider outage: reroute to another opted-in peer/provider or return an explicit unavailable result. Do not fabricate a model response.
- Owner revocation: stop serving locally immediately, erase local ciphertext and credentials within the app's approved storage boundary, and propagate a signed revocation event when connected. Report local revocation and remote acknowledgements separately.

## 6. Repository audit at the time of this ADR

The repository has substantial building blocks, but the following are not equivalent to accredited global production:

- PR #86 adds a shared Rust/libp2p mobile runtime and Android client work, but also contains iOS files/workflows. That conflicts with the current Android-only rollout scope and must be split or have iOS removed before merging into the supported delivery path.
- PR #90 adds a standalone Rust node daemon, Tor/onion deployment material and Android service integration on top of PR #86. Its own ADR-019 states external deployment and independent-network qualification are pending. It is not proof of a running public mesh.
- The Rust Swarm currently constructs Kademlia with `MemoryStore`; DHT provider/routing state is process-memory state. Local shard inventory reannouncement is useful recovery logic, but persistent DHT state and multi-bootstrap loss tests remain to be qualified.
- The Rust Swarm includes relay client, AutoNAT and DCUtR behaviours, but behaviour presence is not proof that relay reservations, public reachability, hole punching, or Tor stream routing work on real networks.
- PR #91 contains the Android storage-reward protocol and a persistent issuer ledger, but it is open/draft and has not produced a deployed issuer or live receipts.
- PR #92 defines a cryptographic Ed25519-to-libp2p-PeerID binding, but it remains a dependent draft and is not yet wired into participant registration, assignments, verifier challenges, and Android fetch.
- PR #78 defines the decentralized target architecture, while PR #75/#79 address discovery scheduling and bootstrap resilience. These need integrated tests against the same deployed runtime, not independent code-presence claims.
- The two-device qualification ADR is a protocol; no physical cross-network test evidence is claimed here.
- No three-or-more independent peer mesh, public multi-network deployment, global Android enrollment, or worldwide coverage is accredited by this ADR.

This audit intentionally distinguishes source-level capabilities from running and independently verified capabilities.

## 7. Release and rollout stages

### Stage 0 — Mergeable Android foundation
- Remove iOS from the Android release dependency chain.
- Compile Rust core for Android ABIs and package native libraries in the APK.
- Verify Android consent, visible foreground-service lifecycle, pause/revoke, battery/resource limits, quota and local deletion.
- Produce owner-signed reproducible APK/AAB artifacts and publish hashes.

### Stage 1 — Local multi-process qualification
- Run at least three peers with independent identities, state directories, and processes.
- Test identity binding, signed capability/consent, DHT discovery, store/fetch, receipt verification, task lease/deduplication, restart and revocation.
- Stop one peer and one bootstrap at a time; demonstrate recovery without a central worker/database.

### Stage 2 — Two physical Android devices
- Use different owners/devices and independent access networks.
- Prove authenticated PeerID in both directions.
- Store and retrieve a signed test ciphertext; verify exact SHA-256 and length.
- Restart the storage device and repeat retrieval.
- Revoke consent and verify local serving stops and local ciphertext is removed.

### Stage 3 — Independent network mesh
- At least three independently administered peers on at least three independent network paths.
- At least two bootstrap hints administered independently.
- Demonstrate DHT/provider discovery, relay or direct path, Tor TCP path as a separate test, replication, task exchange, restart recovery, and failure of one seed/provider.
- Export signed evidence bundles with redacted network metadata.

### Stage 4 — Limited Android beta
- Enroll only owners who explicitly accept the exact resource permissions.
- Enforce per-device quota, network/battery limits, visible controls, pause and revoke.
- Publish release signing provenance, privacy policy, tested Android versions, known limitations, and a revocation channel.
- Measure real unique active peers, independent operators, independent network paths, successful retrievals, uptime, revocation latency and incident rate.

### Stage 5 — Progressive global expansion
- Expand by region and network only after the previous cohort passes reliability and safety thresholds.
- Maintain several independently operated bootstrap peers and multiple transport paths.
- Publish only measured counts and time windows. Never infer worldwide reach from downloads, DHT advertisements, or a single dashboard.

## 8. Required evidence bundle

Each qualification run must retain:
- source commit and release artifact SHA-256;
- test ID, timestamp, software version, Android version/device class;
- unique node ID and PeerID (never private seeds);
- consent policy version and enabled resource permissions;
- authenticated peer connection events and observed PeerID comparisons;
- shard manifest ID, ciphertext digest, byte length, replica receipt and verifier attestations;
- task ID, lease, deduplication, signed result provenance where task execution is tested;
- restart, bootstrap-loss, provider-loss, recovery and revocation outcomes;
- redacted network type/path and failure logs.

Do not publish identity seeds, private keys, enrollment codes, operator secrets, raw personal data, or unredacted IP addresses.

## 9. Definition of "100% decentralized"

IAOGPT may be described as fully decentralized only when all of the following are demonstrated:
- no single service or operator is necessary for peer discovery, identity admission, task routing, state exchange, or shard recovery;
- removing any one bootstrap peer, public gateway, hosted worker, model provider, or operator-controlled node does not stop the remaining qualified mesh;
- at least three independent operators and network paths successfully execute the qualification suite;
- state and task recovery work after restarts and partitions;
- cryptographic admission, consent, revocation and provenance are enforced on every path;
- the evidence bundle can be independently reproduced.

"Worldwide deployment" additionally requires actual enrolled, consented nodes across the regions and networks being claimed. No code change or CI workflow can manufacture that population.

## 10. Decision

Continue engineering toward this architecture. Do not merge a platform scope the owner has excluded, do not treat hosted deployments as the network, and do not mark production gates green without their corresponding runtime evidence.
