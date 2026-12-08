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

Define a deterministic network identifier as a domain-separated digest of the genesis protocol manifest:
`network_id = SHA-256("IAO-MESH-NETWORK-v1" || canonical_genesis_manifest)`.

The genesis manifest contains protocol version, cryptographic suites, message schema hashes, quota/consent policy hashes, and an initial set of independently verifiable public trust anchors for software/release metadata. It contains no operator secret, private key, hosted endpoint, or mandatory bootstrap address.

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

1. Add canonical genesis-manifest parsing, deterministic network_id derivation, version negotiation, and golden cross-language test vectors.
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
