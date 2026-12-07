# ADR-010: Fully decentralized IAOGPT network topology

- **Status:** Accepted as the target architecture; implementation and runtime conformance must be demonstrated separately.
- **Scope:** Peer discovery, federation, task routing, state, trust, and public access.
- **Supersedes:** Any deployment interpretation that makes one hosted API, worker, bootstrap operator, or cloud account a prerequisite for the network to operate.

## Decision

IAOGPT is a peer-to-peer federation of independently operated nodes. No single server, cloud account, company, API provider, bootstrap peer, or operator is the network's authority or a required execution point.

A deployment of one IAOGPT node is a participant, not the network itself. The API, public chat, five-motor supervisor, Tor process, and P2P daemon may be colocated for convenience, but the protocol must not require them to share one machine or one administrative domain. Any participant must be replaceable by another compatible peer.

## Required invariants

1. **No mandatory central coordinator.** Task discovery, peer selection, capability routing, retries, and result aggregation must work peer-to-peer. A web/API gateway may be an optional access point, never the source of truth or sole scheduler.
2. **No mandatory paid host.** The software must be runnable by independent participants on their own devices or infrastructure. The project must not require provisioning a centrally controlled VPS, Render worker, database, or key-value service to form the network.
3. **Bootstrap is not authority.** Bootstrap addresses are merely replaceable entry hints. Use multiple independently administered seeds and peer exchange; cache learned peers locally. Loss or censorship of one seed must not disable already joined peers or make that seed a trust root. A first-time isolated node still needs at least one out-of-band peer hint or a local discovery path; this is a network bootstrap fact, not a central control plane.
4. **DHT records are untrusted discovery data.** Discovery only yields candidates. Every IAOGPT peer must authenticate its libp2p transport identity, prove possession of its application Ed25519 key, bind both identities, sign its capability manifest, prove freshness, and explicitly consent before it is eligible for federation.
5. **No blind assimilation.** Public Internet hosts, arbitrary DHT participants, and commercial model APIs are not automatically trusted IAOGPT peers. Admission requires the IAOGPT protocol and the peer's explicit opt-in. Provider APIs are optional model backends; they are not themselves independent P2P nodes unless a peer exposes the federation protocol.
6. **Distributed task execution.** Tasks are addressed by capability, replicated or gossiped to multiple eligible peers, leased with bounded expiry, and deduplicated by stable task ID. No one worker is indispensable. Results carry peer identity, task ID, timestamps, and verifiable audit metadata.
7. **Distributed state and recovery.** Peer identity remains local to its owner. Network membership, revocations, task receipts, and durable artifacts must have signed, versioned replication with conflict handling and retention policy. Local disk is a cache/queue for one peer, not the global source of truth.
8. **Failure and adversary tolerance.** Design for peer churn, partitions, malicious advertisements, Sybil identities, eclipse attempts, replay, stale leases, and conflicting results. Use rate limits, reputation/attestation or multi-peer corroboration, diverse routing paths, and explicit revocation. A successful handshake alone does not establish honesty or model quality.
9. **Transport plurality.** Native libp2p TCP/QUIC and Tor/onion reachability are transport options. The federation protocol must not depend on a single transport or a single relay. Tor-over-libp2p is a separate capability that must be implemented and integration-tested; an HTTP Tor sidecar does not prove native P2P traffic traverses Tor.
10. **Optional public interface.** The public chat may be hosted as a replaceable frontend. It submits signed/authorized requests to the peer network and can fail without stopping peer-to-peer execution. Privileged operator actions remain subject to cryptographic device and operator authorization.

## Node lifecycle

DISCOVERED_UNVERIFIED -> TRANSPORT_AUTHENTICATED -> IDENTITY_VERIFIED -> CONSENT_VERIFIED -> CAPABILITIES_NEGOTIATED -> ELIGIBLE -> LEASED/ACTIVE.

Any failed signature, identity binding, consent check, replay check, lease refresh, or revocation returns the peer to an ineligible state. A peer is never upgraded solely because it appeared in the DHT.

## Deployment model

- Every participant runs its own node identity, local policy, model backend (if any), storage, and resource limits.
- Participants can join using several independent bootstrap hints, peers learned from prior sessions, local discovery, or an invitation exchange. No bootstrap provider is privileged.
- A participant may contribute only networking and storage, or may additionally opt in to inference, retrieval, verification, or other bounded capabilities.
- A node may be hosted on a personal device, community server, institution, or cloud VM. Hosting choice does not grant network authority.
- No infrastructure should be provisioned or billed by the project owner merely to simulate decentralization.

## Acceptance tests (required before claiming decentralized production)

1. Start at least three independently identified peers under separate processes and administrative/state directories.
2. Join through different bootstrap paths; remove one bootstrap peer and prove existing peers continue discovery, routing, and task exchange.
3. Verify that peer discovery, identity admission, capability negotiation, task scheduling, and result aggregation continue with the public API/gateway offline.
4. Execute the same bounded reasoning task on at least two independent consenting peers; verify signed identities, task deduplication, response provenance, timeout/retry, and audit records.
5. Restart and disconnect peers; prove identity persistence, lease expiry, task recovery, and re-routing without a central database or worker.
6. Reject unconsented, replayed, tampered, stale, mismatched, Sybil-suspicious, and revoked peers.
7. Exercise Tor/onion transport separately from direct TCP and prove the actual libp2p stream path, not just an HTTP sidecar, uses the selected transport.
8. Demonstrate that no single peer, seed, API gateway, cloud account, or model provider is a single point of failure.

## Current implementation boundary

The native /iao/federation/1.0.0 protocol, signed identity/capability exchange, DHT discovery, and optional reasoning handler are code-level building blocks. They do **not** by themselves prove a live decentralized network. In particular, a Compose service definition is not a running peer; a DHT routing peer is not automatically an IAOGPT peer; and CI success is not a multi-peer runtime test.

Until the acceptance tests above pass against independently running peers, report the network as **implementation in progress**, not decentralized production.