# ADR-022 — Opaque peer mesh and emergent intelligence

- **Status:** Protocol design decision; implementation and runtime qualification required.
- **Scope:** Android peers, native libp2p, optional Tor v3 TCP transport.
- **Relationship:** Refines ADR-021. It does not claim that a live mesh exists.

## 1. Core premise

The system is not a central AI service that recruits devices into a named product. It is an emergent, federated intelligence formed by independent peers that cooperate through a public, versioned protocol. A peer does not need to know the product name, global topology, complete model, or any central authority to participate.

"IAOGPT" is a human-facing project name. It is not a runtime identity, trust root, admission authority, or required string in peer messages.

## 2. What a peer knows

Each peer needs only its locally generated Ed25519/libp2p identity and private key; the protocol network identifier and supported versions; the authenticated identity of its current remote peer; the task, ciphertext shard, manifest, or capability explicitly addressed to it; local consent, quotas, resource permissions, and revocation state; and public keys needed to verify the specific signed object it receives.

A peer must not be required to hold a global peer directory, central model, central API address, product label, or complete global state.

## 3. Network identity without a central authority

For protocol v1, the genesis manifest is the exact canonical JSON object:
`{"crypto":"ed25519","network":"opaque-peer-mesh","protocol":1}`.

No additional or missing fields are permitted in v1. Canonical serialization uses UTF-8 JSON with object keys sorted lexicographically and no insignificant whitespace. The network identifier is:
`network_id = SHA-256(UTF8("IAO-MESH-NETWORK-v1\\0") || canonical_genesis_manifest)`.

The v1 golden vector is `53a5f441c22e9890a61bd636a696b277a7af6980f0dfe2552910b9327edec4f4`. Implementations must test this exact vector and reject a different crypto suite, network label, protocol number, missing field, or extra field. Future schema expansion requires a new protocol/genesis version and an explicit compatibility plan; it must not silently alter v1 identity.

The genesis manifest contains no operator secret, private key, hosted endpoint, or mandatory bootstrap address. Software release trust anchors and policy hashes are separate signed metadata and are not silently folded into the v1 network identifier.

The network identifier distinguishes compatible protocol domains; it does not certify a peer or grant authority. A node may verify the manifest from any source because its digest is deterministic. Updates are accepted only when signed according to the threshold policy declared by the manifest, with key rotation and revocation records. Bootstrap addresses remain replaceable discovery hints and never become trust roots.

## 4. Opaque peer protocol

Wire messages use versioned, bounded, canonical envelopes. They contain protocol IDs and cryptographic identifiers, not product-name labels.

Minimum envelope fields: protocol version and network_id; message type and schema version; sender PeerID and fresh nonce; expiry/TTL and bounded payload length; payload digest; signature or authenticated transport binding.

Message classes:
- `peer.hello`: protocol compatibility and ephemeral session capabilities
- `peer.capability`: signed, expiring, least-privilege capability statement
- `shard.offer`, `shard.fetch`, `shard.receipt`: ciphertext-only storage operations
- `task.publish`, `task.lease`, `task.result`: bounded task coordination and signed provenance
- `state.event`, `state.sync`: signed event replication and anti-entropy
- `peer.revoke`: signed local consent/revocation event

Unknown fields are ignored only when the schema explicitly permits it; unknown critical versions are rejected. Enforce maximum message sizes, rate limits, replay protection, TTL, and per-peer quotas before allocation or persistence.

## 5. Emergent intelligence model

No single node contains the complete intelligence. Peers expose bounded capabilities, such as retrieval, indexing, storage, inference, validation, or routing, only when the owner has separately enabled them. A task is decomposed into independently verifiable sub-tasks, assigned using capability proofs and resource limits, and recombined using provenance-aware aggregation.

Storage-only peers receive opaque ciphertext and never decrypt, execute, or infer over received fragments. Inference and CPU execution are separate opt-ins; they are disabled by default. No task may silently escalate a peer's permissions.

A response is accepted only with its task ID, input digest, capability context, peer provenance, and verification policy. Conflicting results are retained as conflicting signed observations until a declared verifier policy resolves them; a central coordinator is not invented as a tie-breaker.

## 6. Discovery and privacy

Discovery may use Kademlia, peer exchange, invitation links, QR codes, or Tor onion addresses. Discovery results are untrusted hints. Authentication occurs through libp2p Noise and application-level Ed25519 proofs. Do not query or expose a central directory of "IAOGPT nodes".

Do not publish stable device identifiers, phone numbers, contact lists, location, personal files, or raw IP addresses as peer metadata. Use rotating transport addresses where feasible. Onion addresses are transport locators, not identity credentials. Tor onion TCP and native QUIC/UDP are distinct paths and must be qualified separately.

## 7. Storage and consent invariants

- Per Android device: maximum 500,000 bytes for all IAOGPT manifests, encrypted shards, indexes, and temporary files.
- Storage is voluntary and ciphertext-only.
- No execution of received fragments.
- Storage, network, background operation, battery, CPU/inference, and remote task execution are independent permissions.
- Pause and revoke are available locally and take effect without coordinator approval.
- A revocation event is signed and propagated when connectivity returns; local serving stops immediately.
- No reward, payment, or redemption claim without funded, auditable backing.

## 8. Required implementation work

1. Keep the v1 genesis manifest exact and minimal; enforce canonical parsing, deterministic network_id derivation, and the published golden vector in Rust and Android bindings. Add future schema versions only through explicit protocol migration.
2. Remove product-name strings and central-service assumptions from peer wire messages; keep the project label only in UI/documentation.
3. Add bounded canonical message envelopes, schema hashes, signature verification, expiry, nonce/replay cache, and fuzz/property tests.
4. Bind every shard/task/receipt to the authenticated PeerID and network_id.
5. Add multi-bootstrap discovery and peer exchange with no single mandatory seed; persist local peer hints safely.
6. Replace process-only DHT assumptions with a tested recovery strategy: signed provider records, reannouncement from verified local inventory, anti-entropy, restart and seed-loss tests. Never treat a local cache as a global DHT.
7. Add task leases, deduplication, retry, provenance and deterministic conflict handling across independent peers.
8. Test Android lifecycle, Orbot SOCKS5 TCP routing, native TCP/QUIC separately, and ensure the advertised path is the path actually used.
9. Produce reproducible Android builds and owner-signed artifacts.
10. Qualify at least two owner-consented Android devices on independent networks, then three independent operators/paths, with signed evidence bundles.

## 9. Acceptance criteria

The design is implemented only when two independently built peers derive the same network_id from the same genesis manifest; peers authenticate and exchange opaque messages without any product-name string or central endpoint; a peer rejects a mismatched network_id, invalid signature, replay, expired message, oversized payload, or revoked capability; encrypted shard transfer and digest verification work across two Android devices on independent networks; restart, bootstrap loss, peer loss, and revocation tests pass; Tor TCP transport is separately proven end-to-end, not inferred from an HTTP onion service; and three independent peers can discover, coordinate and recover without one mandatory node.

Passing source tests is not proof of physical deployment. Worldwide operation additionally requires real, voluntary participants and measured independent network coverage.

## 10. Explicit non-claims

This ADR does not create nodes, install applications on third-party phones, provision onion services, fund rewards, or activate a live global network. It defines the protocol contract and engineering gates needed to build and prove that network.


## 11. Open self-certifying node admission

The mesh supports permissionless discovery and self-certifying enrollment. No central operator, product-name registry, or manual allowlist is required for a peer to create an identity and request basic participation.

### 11.1 Local identity creation and automatic self-signature

On first start, a node generates its Ed25519 keypair locally using the platform cryptographic provider (Android Keystore where supported). The private key never leaves the device. It derives its libp2p PeerID and creates a canonical node descriptor containing:
- network_id and supported protocol versions;
- PeerID and public-key fingerprint;
- supported transport types and bounded protocol capabilities;
- software/protocol compatibility claims;
- resource and consent limits selected locally;
- creation time, expiry, fresh nonce, and descriptor sequence number.

The node signs the canonical descriptor with its own Ed25519 key automatically. This signature proves control of that key and integrity of the descriptor only. It is not a certificate from a central authority, proof of a unique physical device or human, endorsement by other peers, proof of good behavior, or authorization for privileged capabilities.

### 11.2 Permissionless enrollment state machine

Use explicit, monotonic evidence states:
1. **DISCOVERED** — an address or PeerID was learned from an untrusted source.
2. **CHALLENGED** — a fresh nonce challenge was issued over an authenticated session.
3. **SELF_SIGNED** — the peer returned a valid self-signed descriptor and proof of possession bound to the challenge, network_id, and current session.
4. **PROVISIONAL** — protocol, quota, message-size, and consent checks passed; the node may exchange only bounded, low-risk protocol messages.
5. **VERIFIED_CAPABILITY** — a specific capability has passed its own policy checks and may be used within its signed scope and expiry.
6. **SUSPENDED / REVOKED** — local policy, owner revocation, key compromise evidence, abuse limits, or failed verification blocks further service.

A node can reach SELF_SIGNED and PROVISIONAL without a central approval. No state transition grants more permissions than the node owner explicitly enabled. Reverification is required after key rotation, protocol-critical updates, or suspicious behavior.

### 11.3 Mutual verification, not central certification

Peers validate signatures, challenge freshness, network_id, protocol compatibility, expiry, sequence numbers, and capability scope locally. Each peer independently decides whether to communicate, store ciphertext, relay, or accept a task result. Signed observations and revocations can propagate through gossip and anti-entropy, but remote observations remain evidence to evaluate, not unquestionable commands.

No peer may declare another peer globally trusted merely by signing it. A peer signature is an attributable statement by that peer; it is not a global certificate. Cross-peer endorsements, if used, must be scoped, expiring, attributable, and never replace direct proof of possession.

### 11.4 Sybil resistance and abuse controls

Permissionless identity creation cannot by itself prove one identity per physical device or person. The protocol must therefore assume that an attacker can create many keys. Apply per-connection and per-prefix resource bounds where available, rate limits, bounded pending handshakes, storage quotas, capability-specific work limits, peer-diversity requirements, and reputation/observation decay. Do not treat IP address, onion address, device fingerprint, or a self-signature as proof of unique identity. Do not collect personal identifiers as a shortcut to Sybil resistance.

Critical decisions must use independent-peer quorums with diversity constraints and verifiable provenance, not raw peer counts. A quorum is valid only when its policy, threshold, distinct PeerIDs, and independence assumptions are explicit. If independence cannot be established, report the limitation rather than claiming Sybil resistance.

### 11.5 Automatic signatures and privilege boundaries

Automatic self-signing is allowed for the node's own identity descriptor, session challenges, capability statements within locally enabled permissions, shard receipts after actual hash verification, and task-result provenance for work the node actually performed.

Automatic signatures must never:
- sign another peer's identity or attest to a physical device/person uniqueness claim;
- approve software releases, protocol genesis changes, key rotations, or global policy changes unless the key is explicitly authorized by the manifest's threshold governance policy;
- grant CPU, battery, network, storage, inference, or code-execution permissions beyond the owner's local consent;
- sign a shard receipt before fetching and verifying the exact ciphertext digest;
- sign task completion for work not actually executed and evidenced;
- convert a provisional peer into a privileged peer by self-assertion.

### 11.6 Required implementation and tests

Implement:
- Android-first Ed25519 key generation/storage and deterministic PeerID derivation;
- canonical descriptor serialization and automatic self-signature;
- nonce-bound proof-of-possession tied to network_id and authenticated libp2p session;
- bounded enrollment state machine with durable local state and revocation;
- peer-exchange/gossip discovery from multiple replaceable sources;
- duplicate-key, stale-sequence, replay, network-mismatch, expired-descriptor, malformed-payload, signature-substitution, and key-rotation tests;
- Sybil-load tests proving that thousands of provisional identities cannot exhaust memory, disk, CPU, or outbound connection budgets;
- two-device physical qualification showing self-enrollment and verified capability exchange without central registration.

### 11.7 Acceptance criteria

Open enrollment is accepted only when a fresh node can generate its identity, self-sign its descriptor, answer a nonce challenge, reach PROVISIONAL, and exchange bounded protocol messages with an independently operated peer without contacting a central service. It must remain unable to access any capability not explicitly consented to. Tests must demonstrate that replay, impersonation, network mismatch, quota abuse, and privilege escalation are rejected.

This is permissionless protocol admission, not anonymous unlimited resource access and not automatic global trust. Physical deployment still requires real participating devices and evidence from independent network paths.
