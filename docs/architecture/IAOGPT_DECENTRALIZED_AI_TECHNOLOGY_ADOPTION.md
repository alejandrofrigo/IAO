# IAOGPT decentralized AI technology adoption and external activation

**Revision:** 2026-12-26  
**Authority:** architecture and release-readiness reference  
**Runtime status:** prepared in repository; no claim of external production activation.

## Executive decision

IAOGPT already contains a substantial decentralized networking substrate. The correct next step is to consolidate and qualify it, not install every fashionable AI framework into the core. The core must remain transport- and platform-flexible, with no required central coordinator, hosted registry, vendor API, blockchain, Linux host, or paid relay.

The machine-readable source of truth is `config/decentralized-ai-stack.json`. Its status labels distinguish code present from real-world external verification. The validator is `tools/check_decentralized_ai_stack.py`.

## Technology map: what exists and what to adopt

| Technology | IAOGPT role | Repository assessment | Decision |
|---|---|---|---|
| libp2p | Multi-transport P2P, identity-bound secure sessions | Python and Rust implementations; Kademlia, identify and transport stack present | Keep as core networking layer |
| Kademlia DHT | Decentralized peer/content routing | Discovery and durable record store exist | Keep; diversify routing and never treat records as consent |
| GossipSub | Signed candidate/event dissemination | Signed, bounded candidate topics exist | Keep; retain quotas, validation, expiry and replay protection |
| AutoNAT + Circuit Relay v2 + DCUtR | Reachability assessment, fallback relay and direct hole-punch upgrade | Implemented in selected runtime profiles; public reachability still needs independent proof | Keep optional relays, no relay authority |
| Noise / QUIC TLS | Authenticated encrypted channels | Existing transport implementations | Keep; reject insecure fallback |
| Ed25519 | Stable peer identity and bilateral consent | Existing identity/admission protocol | Keep; bind to transport PeerID |
| IPFS/Kubo | Candidate discovery and content addressing | Local Kubo API peer discovery tests exist | Keep as optional discovery/content adapter; never require a hosted pinning service |
| Bitswap, IPLD, CAR | Content-addressed block transfer and portable snapshots | Not integrated into the live federation replication daemon | Implement as a separate adapter after shard integrity, encryption, quota and remote-receipt tests |
| A2A | Interoperability with independently built AI agents | Not integrated | Add an adapter for discovery and task exchange; advertise only implemented skills and require peer admission before task execution |
| MCP | Standardized tool/resource interface | Not a P2P transport; its host/client/server architecture includes a host that manages permissions | Optional local tool adapter, never the federation backbone |
| W3C DID + Verifiable Credentials | Portable identities and independently verifiable claims | Not integrated; current Ed25519 identities are native IAOGPT identities | Add an optional DID/VC bridge without replacing PeerID or making a ledger mandatory |
| UCAN | Delegable, attenuated capability tokens | Not integrated; IAOGPT has native signed capability grants/leases | Evaluate as an interoperable token format; preserve local revocation, expiry, audience and least privilege |
| CRDTs (e.g. Automerge) | Multi-writer conflict-free shared state | Not integrated; durable queues/journals are not CRDTs | Add only for data that genuinely needs multi-writer convergence; retain event provenance |
| Flower / OpenFL / Hivemind | Federated learning and distributed model training | Not part of the core peer runtime | Optional workload plugin; never a dependency for agent discovery, chat or federation |

## Required integration architecture

### 1. Network substrate

- Keep libp2p as the native peer transport and Kademlia as one discovery source.
- Use GossipSub for signed bounded announcements, not for trust decisions.
- Use AutoNAT to classify dialability, Circuit Relay v2 for opt-in fallback, and DCUtR for direct upgrades where supported.
- Keep TCP/QUIC/WebSocket and browser transports independently negotiable. A peer may support only one.
- Keep Tor as an additional privacy route, not a mandatory global dependency.
- Bootstrap peers and relays are replaceable routing aids; none can grant membership or authority.

### 2. Identity and authorization

- Continue to bind the libp2p PeerID to proof of possession of the peer's Ed25519 application key.
- Keep bilateral, nonce-bound consent separate from identity, reachability and discovery.
- Map the existing signed capability lease model to UCAN-style audience, resource, action, expiry and attenuation semantics when implementing cross-vendor delegation.
- Add W3C DID/VC interoperability as a bridge, not a replacement identity authority. Do not require a blockchain or centralized DID resolver.
- Never infer operator independence from multiple PeerIDs. Require separately controlled operator attestations and preserve their provenance.

### 3. Agent and tool interoperability

- Implement A2A as the external agent-to-agent protocol adapter. Discovery may use an A2A Agent Card; task execution must be bound to authenticated peer identity, explicit consent, scoped capabilities, quotas and idempotency.
- Implement MCP only as an optional interface to local tools/resources. MCP's host-managed client/server model is useful for tool composition but is not a decentralized peer-discovery or transport layer.
- Do not advertise an A2A skill, streaming mode, task lifecycle or authentication scheme until its endpoint is actually implemented and covered by interoperability tests.

### 4. Content and durable replication

- Keep encrypted replication, per-peer durable journals and signed remote receipts as the authoritative federation data path.
- Add CID/multihash/IPLD/CAR and Bitswap as an adapter for content-addressed blocks. Encrypt private payloads before they enter public content-addressed networks; IPFS content is public by default.
- A CID proves content identity, not availability, confidentiality, persistence or independent ownership.
- Require a remote signed receipt, remote restart persistence and source-loss retrieval before marking a replica durable.
- Use CRDTs only for shared multi-writer state; they do not replace authorization, audit provenance or source-of-truth policy.

### 5. Distributed AI workloads

- Keep inference and task execution as capability-scoped work offers negotiated peer-to-peer.
- Flower/OpenFL/Hivemind are candidates for federated training, not interchangeable peer-network stacks. Training must be opt-in, resource-bounded and separately evaluated for poisoning, privacy leakage and model-update provenance.
- A model update must not become trusted merely because it passed through an aggregation round. Require signed provenance, validation and rollback.

## External activation sequence

1. Qualify an immutable release commit and OCI digests; never deploy mutable `latest` as release evidence.
2. Start a persistent peer with durable identity, journal, DHT and audit state.
3. Verify health and restart recovery locally.
4. Verify inbound reachability from an independent network, separately for TCP, QUIC, WebSocket and onion routes.
5. Discover external peers; keep them in `DISCOVERED_UNVERIFIED`.
6. Authenticate identity and complete bilateral signed consent before admission.
7. Exchange a signed application message and verify the remote receipt.
8. Replicate encrypted content to a separately operated peer; restart both endpoints and verify the remote receipt persists.
9. Remove the source from service and retrieve the content from the replica; record a signed recovery proof.
10. Only then claim independent federation durability. Repeat from a different peer pair to measure resilience.

## Release and evidence gates

The following states are not interchangeable:

`DISCOVERED` → `TRANSPORT_CONNECTED` → `AUTHENTICATED` → `CONSENTED` → `ADMITTED` → `MESSAGE_RECEIPT_VERIFIED` → `REMOTE_REPLICA_DURABLE` → `SOURCE_LOSS_RECOVERY_VERIFIED`.

CI, a successful container build, a public DHT candidate, an HTTP 200, a GitHub Pages site or a single operator controlling multiple keys cannot satisfy the final three gates.

The current external-deployment manifest intentionally records zero independently verified public peers and no verified remote durable replication/source-loss recovery. It must be updated only from actual signed runtime evidence, never from a planned configuration.

## Primary references

- [libp2p protocols](https://libp2p.io/docs/protocols)
- [libp2p AutoNAT](https://libp2p.io/docs/autonat)
- [libp2p hole punching](https://libp2p.io/docs/hole-punching)
- [libp2p pub/sub and GossipSub](https://libp2p.io/docs/pubsub)
- [IPFS architecture and subsystems](https://docs.ipfs.tech/concepts/how-ipfs-works/)
- [IPFS Bitswap](https://docs.ipfs.tech/concepts/bitswap/)
- [IPFS pinning and persistence](https://docs.ipfs.tech/quickstart/pin/)
- [A2A v1.0 specification](https://a2a-protocol.org/dev/specification/)
- [MCP architecture](https://modelcontextprotocol.io/specification/2024-11-05/architecture/index)
- [W3C Verifiable Credentials Data Model 2.0](https://www.w3.org/TR/vc-data-model/)
- [Hivemind decentralized training](https://github.com/learning-at-home/hivemind)
- [Flower federated learning](https://github.com/flwrlabs/flower)
- [OpenFL federated learning](https://github.com/securefederatedai/openfl)

## Non-goals and safeguards

This adoption does not create third-party operators, consent, public IP addresses, domains, firewall rules, storage quotas, or paid infrastructure. It does not make GitHub Actions a 24/7 runtime. No existing workflow is cancelled, and no remote peer code is installed or executed by discovery.
