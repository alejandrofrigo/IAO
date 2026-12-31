# IAOGPT autonomous agent peer fabric

## Objective

Remove the requirement for a human to manually discover, start, supervise, or coordinate every federation agent. IAOGPT may create and operate its own autonomous peer processes inside resources already made available to its runtime. This is a human-operations reduction, not a claim that computation or physical infrastructure can be created from nothing.

## Core distinction

1. **Autonomous agent peer:** a separately executing agent process with its own persistent Ed25519 key, libp2p PeerID, bounded state directory, resource budget, and lifecycle. It can be created, restarted, upgraded, paused, and retired by the local autonomous supervisor under pre-authorized policy.
2. **Virtual/local peer:** an autonomous agent peer sharing a host, network boundary, operator, storage substrate, or failure domain with other peers. It is a real process and can test protocols, distribute work, and provide local redundancy, but it is NOT an independently operated peer and MUST NOT count toward independent-operator quorum, external accreditation, or Byzantine fault-tolerance claims.
3. **Independent peer:** a peer with separately controlled runtime and failure domain, verified through evidence stronger than a distinct key or PeerID. It may be operated by an autonomous agent; a human need not supervise it continuously, but its compute and storage must actually exist and its authority/consent must be valid.

Multiple identities, containers, virtual machines, browser contexts, or processes under one control boundary do not prove operator independence. This prevents Sybil identities from manufacturing trust or quorum.

## Autonomous local fabric

A local supervisor MAY maintain a configurable pool of agent peers without human intervention after the owner has authorized the supervisor, resource ceiling, persistence location, and allowed capabilities.

Each peer MUST have:
- a unique, persistent Ed25519 identity and corresponding libp2p PeerID;
- a separate durable state directory and replay-protection namespace;
- explicit parent/supervisor provenance without sharing signing keys;
- a bounded CPU, memory, storage, bandwidth, and process budget;
- a signed capability manifest and short-lived local authorization lease;
- restart-safe message queues, event journals, and signed status;
- deterministic shutdown, revocation, and key-rotation procedures.

The supervisor MUST NOT generate unlimited peers, bypass quotas, or infer consent to expose the host as a relay, storage provider, compute provider, or public endpoint. Resource use is constrained by the pre-authorized policy. A local supervisor is an execution manager, not a federation-wide authority: other operators and peers do not trust it merely because it created identities.

## Decentralized self-organization

The local fabric and the wider federation use replaceable, non-authoritative discovery and coordination mechanisms:
- libp2p Kademlia DHT for peer and content routing;
- signed GossipSub announcements for bounded candidate and event dissemination;
- DANTE-style adaptive overlay management to adjust peer links from local observations without global knowledge or a central topology controller;
- AutoNAT, DCUtR/hole punching, Circuit Relay v2 and WebRTC where supported, with relays treated only as transport;
- Vault-style decentralized repair using erasure-coded fragments, gossip-based candidate selection and publicly verifiable selection evidence;
- content-addressed manifests and signed receipts for replication and recovery;
- CRDT synchronization only for state that genuinely requires concurrent multi-writer convergence.

These are complementary techniques, not one product that removes the need for compute nodes. Implementations must be pinned to supported versions and marked available only after integration tests and live qualification.

## Self-replenishment and failure handling

The supervisor may detect a failed local agent, verify its last signed checkpoint, start a replacement with a new identity, and recover authorized state from local durable journals or verified replicas. It MUST NOT copy a peer's private key into a replacement identity or represent the replacement as the same peer. Continuity is established through signed lineage and recovery evidence, not identity impersonation.

When a local host or storage substrate is lost, only replicas on other actual failure domains can provide independent recovery. Replicas on sibling processes or containers sharing the same disk are local redundancy, not independent durability.

## Evidence model

Report separate counters and evidence for:
- autonomous_agent_processes
- distinct_persistent_peer_ids
- local_virtual_peers
- independent_operator_peers
- independent_failure_domains
- authenticated_connections
- bilateral_consent_leases
- signed_messages_verified
- remote_durable_replica_receipts
- source_loss_recoveries_verified

A local multi-agent test can prove lifecycle automation, identity separation, protocol interoperability, and local recovery. It cannot prove independent federation membership, global decentralization, Sybil resistance, or remote durability.

## Rollout gates

1. Implement a resource-bounded local agent supervisor and persistent peer registry.
2. Test creation, restart, key isolation, shutdown, revocation, and crash recovery for multiple local peers.
3. Connect local peers through the same transport and signed application protocol used by external peers.
4. Add DANTE-inspired adaptive link selection and measure churn, partition recovery, and routing efficiency.
5. Add Vault-inspired erasure-coded repair only after independent shard receipts and retrieval verification are implemented.
6. Preserve separate external accreditation gates for independently controlled peers and failure domains.
7. Keep all hosted registries, cloud coordinators, centralized identity authorities, and vendor control planes optional; the federation core must remain operable without them.

## Research references

- DANTE, A Self-Adapting Peer-to-Peer System: https://gsyc.urjc.es/~anto/papers/2006-ap2pc.pdf
- DANTE self-managed topologies: https://www.sciencedirect.com/science/article/abs/pii/S1389128608002946
- Vault, Decentralized Storage Made Durable: https://arxiv.org/abs/2310.08403
- libp2p Kademlia DHT: https://libp2p.io/docs/dht
- libp2p decentralized hole punching: https://research.protocol.ai/publications/decentralized-hole-punching/seemann2022.pdf
- libp2p WebRTC: https://libp2p.io/docs/webrtc
- Sybil attack analysis: https://people.cs.georgetown.edu/~clay/research/pubs/piro-sybil.pdf

## Current implementation status

This document defines the architecture and acceptance boundaries. It does not claim that the local agent supervisor, DANTE overlay adaptation, Vault repair protocol, or a no-human external federation is already implemented. Each item requires executable code, tests, and runtime evidence before being marked complete.