# ADR-010: Global mobile and heterogeneous edge-node assimilation

Status: proposed protocol contract; implementation and worldwide operation are not yet verified.

## Objective

The federation has no fixed global ceiling on the number of nodes, devices, regions, or aggregate storage. Capacity must grow with participating peers; per-device resource offers and local safety controls remain enforced.

IAOGPT must continuously discover and automatically assimilate compatible nodes across a heterogeneous peer-to-peer network: Android and iOS phones, desktops, laptops, home servers, and other voluntarily participating devices. There is no mandatory central registry or central admission authority.

"Automatic assimilation" means that the network performs discovery, protocol negotiation, cryptographic verification, quota negotiation, and provisional membership without a human approving each peer one by one. The target is 100% reconciliation of all eligible, reachable, compatible devices whose clients are installed and whose signed participation offers are active. A device must never disappear silently from the process: it must be admitted or carry an auditable retry/terminal reason. This is a measurable engineering objective, not a guarantee that every phone worldwide can be forced online, made compatible, or enrolled. It does not mean silently taking storage, battery, CPU, bandwidth, files, or compute from a device. Each device's owner/operator enables the node client once and publishes a signed, revocable resource offer. Thereafter compatible peers can be admitted automatically under that offer.

## Global scale and assimilation completion

- No hard-coded maximum for global node count, device count, geographic spread, or aggregate storage.
- Use sharded/partitionable peer inventories, bounded local queues, idempotent jobs, retry with backoff, resumable transfers, and reconciliation across restarts.
- Measure completion as admitted-and-receipted eligible devices divided by all eligible devices discovered or registered during the measurement window, with explicit exclusions and terminal reasons. Target 100%; do not claim it without complete denominator reconciliation.
- Local per-device quotas, abuse controls, and backpressure do not constitute a global network-size cap.

## Membership state machine

1. DISCOVERED_UNVERIFIED: a DHT, mDNS/local-network, QR/bootstrap, onion directory, or signed peer exchange reveals a candidate. This state grants no trust or resources.
2. CRYPTOGRAPHICALLY_VERIFIED: the candidate proves possession of its Ed25519 key, binds the application identity to its transport identity, passes a fresh nonce challenge, and presents a current signed node manifest.
3. OFFER_VERIFIED: the node manifest carries explicit opt-in, supported protocol versions, platform class, lease expiry, resource ceilings, supported storage/compute roles, and a revocation key.
4. AUTO_ADMITTED: the local policy verifies the offer and automatically adds the peer to the federated membership inventory. No central operator approval is needed.
5. ACTIVE_LIMITED: only the capabilities and resource ceilings in the signed offer may be used. Storage-only peers receive no compute tasks. Compute tasks require a separate declared capability and execution sandbox.
6. PAUSED / REVOKED / EXPIRED / QUARANTINED: participation stops immediately on revocation, lease expiry, failed re-verification, quota breach, or protocol/security failure. Re-entry requires a fresh signed offer and handshake.

Discovery is open; membership verification is automatic; resource use is constrained by the peer's signed offer. A peer cannot grant itself additional permissions by advertising them.

## Mobile edge-node profile

The first mobile profile is deliberately storage-first and low-power:

- Store opaque, authenticated-encrypted IAOGPT data shards only; never execute a received shard as code.
- Use independently encrypted chunks with content hashes, authenticated metadata, versioning, and signed manifests.
- Keep decryption keys separate from shard storage; a storage peer must not be able to reconstruct the complete model or read plaintext.
- Replicate shards across independently identified peers and maintain a repair plan for churn/offline devices.
- Enforce per-node maximum bytes, maximum shard size, maximum concurrent transfers, bandwidth ceilings, and lease duration.
- Default to charging/Wi-Fi/idle windows where the platform exposes those signals; allow the user to pause or revoke at any time.
- Do not request contacts, photos, messages, location, microphone, camera, or unrelated file access.
- Do not assume iOS/Android background execution is permanent. Mobile peers are intermittent; availability leases and replication must tolerate sleep, OS suspension, uninstall, and network changes.

Compute participation is an independent opt-in role. It requires a declared workload class, bounded CPU/RAM/time/network budgets, a sandbox with no ambient filesystem or credential access, and an abort path. Storage-only peers never run compute.

## Automatic discovery and admission

The node client periodically performs bounded peer discovery through available transports: libp2p DHT, peer exchange, local discovery where supported, and Tor/onion bootstrap. Multiple independent bootstrap paths are preferred so no single directory is authoritative. DHT records are hints, not trust roots.

For each candidate, the client automatically:
- deduplicates by cryptographic node identity;
- validates protocol version and public-key binding;
- performs a fresh challenge-response and checks lease/replay protection;
- verifies the signed resource offer and explicit opt-in;
- negotiates the intersection of supported capabilities and quotas;
- writes a durable, auditable membership record;
- starts only the roles included in the signed offer;
- periodically revalidates the peer and withdraws it on expiry or failure.

No central allowlist is required for public auto-admission when the peer's own signed offer is valid and the local node policy allows that protocol/capability class. Local policy can still deny malicious, incompatible, abusive, or over-quota peers.

## Cryptographic shard format

A future shard transport must use an authenticated-encryption construction from a maintained cryptographic library, unique nonces, key separation, signed manifests, content-addressed integrity checks, and versioned format identifiers. The protocol must not invent cryptography. Each shard is encrypted before leaving the source node. Transport encryption is additional protection, not a substitute for at-rest encryption.

The network must not publish secret keys, API credentials, operator identity material, or personal data as model shards. Model updates are signed and versioned; a peer accepts only shards matching a verified manifest and local quota.

## Acceptance tests required before production claims

- Two or more independent node clients discover each other without a central registry.
- A valid signed opt-in offer is automatically admitted without manual per-peer approval.
- A candidate without opt-in, with a forged signature, replayed nonce, expired lease, mismatched transport identity, or invalid quota is rejected/quarantined.
- A storage-only phone profile stores encrypted shards and cannot decrypt or execute them.
- Quota enforcement rejects oversized shards and stops transfers at byte/bandwidth ceilings.
- Revocation, expiry, app uninstall, offline churn, and restart remove stale routes and trigger replica repair.
- Android and iOS builds pass platform-specific permission, background-execution, battery, and storage tests.
- A multi-node test proves shard reconstruction from independent replicas and verifies hashes/signatures.
- A load test measures discovery, churn, replication, and resource overhead before scaling claims are made.

## Current repository boundary

The existing repository already has unverified DHT discovery, Ed25519 libp2p handshake, signed GPT capability manifests, and explicit-consent federation paths. Those are useful foundations, but they do not yet constitute this mobile shard protocol. There is no verified Android/iOS edge-node application, encrypted shard data plane, global automatic admission across public nodes, or measured million-node network. This ADR defines the target contract and the evidence required to claim it.


## Implementation status (PR #80)

The repository branch now includes an initial executable protocol slice:
- `omega/edge_shards.py`: AES-256-GCM chunk encryption, signed manifests, opaque quota-limited storage, and key-holder-only authenticated reconstruction. Callers can pin the expected Ed25519 signer key; a self-signature alone is not treated as a trust root.
- `omega/edge_admission.py`: signed resource offers, explicit storage/compute opt-in, hard resource ceilings, persistent SQLite admission, nonce replay rejection, leases, and revocation.
- `omega/libp2p_federation.py`: the `edge.resource.offer` capability and offer exchange over an already mutually authenticated libp2p stream; remote offer public key must match the transport-bound application identity.
- `tools/iao_libp2p_federation_node.py`: persistent admission registry is wired into the live node entrypoint only when both `IAO_LIBP2P_CONSENT=true` and the separate `IAO_EDGE_ADMISSION_ENABLED=true` are explicitly set. Both default to disabled.
- Unit tests cover shard reconstruction, signer pinning, resource offer validation, admission persistence, replay rejection, lease expiry, revocation, and protocol registration.

This does **not** yet provide a native Android/iOS application, a mobile background-service implementation, distributed shard retrieval/replication or repair, multi-platform device permission/battery enforcement, or a measured public network. Those remain acceptance gates; browser integration tests are not evidence of native mobile deployment. The runtime does not silently opt devices in.


## Follow-on implementation: replication and native client cores

The PR now also contains:
- `omega/edge_replication.py`: persistent replica inventory (SQLite), opaque ciphertext storage, pinned manifest signer keys, authenticated replica receipts, per-shard replica counts, under-replication repair plans, verified receipt fan-out, and failover retrieval that checks ciphertext digest and peer transport attestation.
- `omega/libp2p_federation.py`: authenticated `edge.shard.store` and `edge.shard.fetch` stream messages; storage peers return signed receipts and only serve locally held ciphertext. The frame ceiling is bounded at 1 MiB to accommodate the manifest plus one maximum-sized encrypted shard.
- `tools/iao_libp2p_federation_node.py`: replication starts only with local federation consent, separate `IAO_EDGE_REPLICATION_ENABLED=true`, and explicit pinned Ed25519 signer public keys in `IAO_EDGE_SIGNER_TRUST_KEYS`. Storage byte/object quotas are configurable and default to bounded values.
- `mobile/android`: native Android app foundation, explicit opt-in/revocation UI, ciphertext-only quota vault, frame codec, WorkManager constraints, and an Android build workflow.
- `mobile/ios`: Swift package core for explicit consent, protected ciphertext vault, quota checks, frame codec, and macOS Swift tests.

## Remaining platform and network gates

The Android transport interface and iOS transport protocol are currently seams, not concrete libp2p implementations. The Android worker intentionally does not claim to join the overlay. The iOS package is not yet a signed/installable Xcode app and has no BackgroundTasks registration. Both platforms still need a native libp2p host/stream adapter, device identity provisioning and signed resource offers, real-device lifecycle/thermal/battery tests, and interoperability tests against the Python node.

The Python replication API now supports authenticated store/fetch and repair planning, but global repair orchestration is not yet a continuously running supervisor loop. A healthy local replica plan or passing unit test is not evidence that multiple public peers are online. No live external replica, Android/iOS device, or worldwide node count is claimed.


## Persistent replication execution path

A local publisher entrypoint `tools/iao_edge_publish.py` now encrypts a local payload using a caller-supplied 32-byte key, signs the shard manifest with the node identity, stores the ciphertext locally, and creates a durable replication job. The encryption key remains in caller custody and is not placed in the manifest, database, or peer payload.

The persistent libp2p node loop now checks queued replication jobs after each discovery/verification cycle and sends ciphertext to currently verified peers using the authenticated `edge.shard.store` stream. It accepts only signed receipts bound to the peer's authenticated Ed25519 identity, records the remote locations, and reports pending/completed/degraded jobs. The publisher's local copy counts toward the desired total replication factor. Interrupted RUNNING jobs are eligible for retry after process restart.

This is a functioning code path when the node is configured with explicit local consent, replication opt-in, pinned signer keys, a persistent state directory, and live peers advertising the store capability. It has not yet been observed operating against independent public nodes; CI simulations do not substitute for that live test.
