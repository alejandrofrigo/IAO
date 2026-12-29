# IAOGPT decentralized-only federation contract

**Normative, permanent, and non-configurable.** IAOGPT's sovereign federation has one operating model: decentralized peer-to-peer. A centralized mode or centralized fallback is forbidden.

## Authority boundary

Only cryptographically authenticated peers participating through open P2P protocols may hold federation authority. No repository, hosted API, DNS provider, cloud account, CI runner, model API, bootstrap peer, relay, gateway, local registry, or operator-controlled service is a trust root, membership authority, global scheduler, source of truth, or required recovery service.

## Required decentralized mechanisms

- **Identity and consent:** persistent self-certifying Ed25519 identities, authenticated transport binding, challenge freshness, bilateral signed admission, scoped capability leases, local revocation. Distinct keys or successful handshakes prove protocol identities only, never independent operators or failure domains.
- **Discovery:** Kademlia DHT, peer exchange and signed GossipSub announcements in the native Rust edge Swarm and Python federation runtime. Discovery is candidate information only; no listing creates membership. GitHub, HTTPS and onion HTTP directory feeds are disabled and are not federation paths.
- **Adaptive topology:** DANTE-inspired local reconnection and load-aware overlay adaptation, constrained for strict decentralization. The original DANTE research permits star-like topologies under low load; IAOGPT MUST NOT adopt a star/single-hub configuration. Enforce bounded peer degree, multiple disjoint routes, no indispensable articulation peer, and local rebalancing after churn. Degree or routing prominence never grants authority.
- **Transport:** libp2p TCP/QUIC/WebSocket/WebRTC where supported, direct NAT traversal and optional peer-operated Circuit Relay v2. A relay forwards traffic but has no membership or content authority.
- **Storage:** content-addressed manifests, encrypted shards, peer-to-peer block exchange, erasure coding and signed durable receipts. Vault-style gossip and publicly verifiable selection may guide repair.
- **Coordination:** peer-to-peer signed task leases, fencing tokens, deduplication, deterministic conflict resolution and replicated event logs; no singleton scheduler. BFT validator membership requires independently verified failure domains; the current protocol-peer cache explicitly reports zero such proofs.
- **Recovery:** anti-entropy, peer-local journals, multiple independent replicas and source-loss retrieval. Bootstrap or hosted-service loss must not invalidate existing peer trust or data.
- **AI execution:** each peer runs local models or requests inference from bilaterally admitted IAOGPT peers. The sovereign model adapter factory exposes only local loopback Ollama; hosted vendor model APIs and arbitrary HTTPS model gateways are removed from the router and cannot be used as fallback.
- **Autonomy:** supervisors may create/restart bounded local agent processes under prior resource authorization. These are local virtual peers until independent control and failure domains are proven.

## Cross-runtime identity interoperability

Browser peers and native Python/Rust peers derive the same libp2p PeerID from the same Ed25519 public key. The browser serializes the libp2p `PublicKey` protobuf (`08 01 12 20 || raw_public_key`), wraps it in the identity multihash, and renders the canonical base58btc PeerID. A SHA-256 digest of the raw browser public key is not a libp2p PeerID and MUST NOT be used as a federation identity. The browser and native test suites share a deterministic Ed25519 PeerID test vector.

## First contact without vendor infrastructure

The sovereign runtime ships with **no built-in public bootstrap host, vendor rendezvous, hosted directory, or fixed seed list**. A new peer obtains first contact from an explicit peer invitation (signed multiaddress/QR or equivalent), local-link discovery where supported, or a peer address exchanged by an already admitted participant. Once a peer connection exists, Kademlia DHT and signed peer exchange expand discovery. Operator-supplied peer addresses are connectivity hints only; they confer no trust, membership, or authority. If no peer address is available, the node remains locally operational and does not silently contact a vendor bootstrap service. First-contact routes are literal peer-bound IPv4/IPv6 multiaddresses, local mDNS, or peer-operated onion addresses; DNS/DNSADDR resolution is deliberately rejected so public DNS is not a bootstrap dependency.

## Permanent fail-closed rules

1. If native P2P is unavailable, the federation reports degraded/offline and preserves local state; it MUST NOT switch to a central registry, hosted API, cloud worker, or vendor endpoint.
2. Bootstrap peers and relays are replaceable connectivity participants, never roots of trust or membership authorities.
3. No peer may become a single indispensable hub, articulation point, scheduler, or supernode; enforce bounded degree and redundant independent routes.
4. GitHub, arbitrary HTTPS and onion HTTP directories are not discovery sources. Peer candidates arrive through DHT, signed GossipSub and direct peer exchange only.
5. An HTTP endpoint responding successfully is not a peer identity, federation membership, bilateral consent, or a replica receipt.
6. A distinct key, process, container, browser tab, or virtual machine does not by itself establish an independent operator or failure domain.
7. CI, GitHub Actions and source repositories are temporary development/qualification tools only; GitHub Pages is not deployed and CI artifacts are not federation distribution. Peers serve their own client and release assets.
8. Any new central dependency in the sovereign path is a release-blocking regression and must be rejected or isolated.

## Legacy isolation register

| Component | Existing behavior / risk | Required treatment |
|---|---|---|
| `omega/federation_discovery_engine.py` | GitHub raw/API-backed node directory; probes arbitrary public API URLs | Exclude from membership discovery; replace with DHT and signed peer exchange |
| `omega/federation_discovery.py`, `omega/federation_discovery_controller.py`, `omega/federation_autojoin.py`, `omega/external_network.py`, `omega/peer_gossip_supervisor.py`, `omega/replica_discovery_http.py` | Legacy GitHub/HTTPS/onion directory workers | Replaced by no-network P2P-only compatibility facades; native peer runtime owns discovery |
| `tools/iao_federation_agent.py`, `tools/iao_federation_autojoin.py`, `tools/iao_federation_autonomy.py`, `tools/iao_federation_autonomous.py` | Legacy endpoint-feed and HTTP autojoin tools | Disabled; no URL-based candidate or enrollment path |
| `omega/federation_autonomous_hub.py` | Hosted search/delegation hub | Disabled; no central delegator or hosted search API |
| `omega/release_distribution.py`, `tools/iao_peer_package_mirror.py` | HTTPS/GitHub package release and mirror | Signed peer-addressed V2 announcements and libp2p release streams; HTTP mirror disabled |
| `.github/workflows/peer-release-distribution.yml`, `.github/workflows/p2p-public-discovery-evidence.yml` | GitHub release publishing and scheduled public DHT scans | CI-only qualification; no release publication, scheduled network discovery, or artifact distribution |
| `omega/federation_registry_api.py` | HTTP endpoint registration persisted via GitHub-backed engine | Excluded from sovereign runtime; retain only a fail-closed compatibility facade |
| `omega/federation_evidence_feed.py` | GitHub raw-content candidate feed | Permanently disabled; P2P-only compatibility facade |
| `omega/onion_discovery.py` | Legacy HTTP(S) onion directory fetcher | HTTP fetching removed; local onion addresses and signed GossipSub records only |
| `web/federation/tor-directory.json`, `web/iaogpt-node.json` | Static hosted peer-directory descriptors | Removed; no hosted directory endpoint in federation |
| `omega/central_coordinator.py` (disabled legacy entrypoint; no coordinator or control plane) | Local process observer/coordinator | Never grant global federation authority or mandatory runtime role |
| `omega/federation_candidate_registry.py` | In-memory candidate registry | Cache/test utility only; not membership truth |
| `omega/federation_participant_registry.py` | In-memory participant registry | Cache/test utility only; not membership truth |
| `vercel.json`, `render.production.yaml`, `fly.toml`, `compose.production.yaml`, `.github/workflows/deploy-cloud-run.yml`, `.github/workflows/iaogpt-persistent-onion-deploy.yml` | Hosted API/SSH deployment recipes | Removed from the repository; must not be reintroduced into the sovereign path |

## Evidence gates

Report separate values for discovered candidates, transport-connected peers, authenticated identities, bilateral consent, admitted members, independent operators, independent failure domains, signed messages, durable remote receipts, and verified source-loss recoveries.

Full decentralized operation is accredited only when independently controlled peers demonstrate mutual authentication, explicit consent, signed exchange, durable replication, source-loss recovery, and continued operation after removal of every optional bootstrap and hosted dependency. A code policy, simulation, or CI pass cannot substitute for that runtime evidence.

## Research basis

- libp2p Kademlia DHT: https://libp2p.io/docs/dht
- IPFS DHT and Bitswap: https://docs.ipfs.tech/concepts/dht/ and https://docs.ipfs.tech/concepts/bitswap/
- DANTE self-managed topologies: https://www.sciencedirect.com/science/article/abs/pii/S1389128608002946
- Vault decentralized durable storage: https://arxiv.org/abs/2310.08403
- libp2p Circuit Relay v2: https://libp2p.io/docs/circuit-relay

## Status

The native Rust edge Swarm now includes signed GossipSub peer announcements with origin binding, TTL and address validation. The Python peer runtime also transports Ed25519-signed BFT proposals, votes and view-change messages over a dedicated GossipSub topic into a crash-durable, replay-safe inbox. Protocol-verified peers are no longer labeled as independent operators: their failure domains remain `UNVERIFIED` until separately attested. BFT membership and quorum certification remain inactive until a valid independent failure-domain set exists. The Python federation runtime uses its peer-signed GossipSub and DHT exchange. GitHub candidate feeds, external onion HTTP directory fetches, the hosted node manifest, the GitHub knowledge service, the GitHub candidate-feed handoff, Cloud Run deployment, SSH persistent-host deployment controller, legacy production stack, vendor model adapters, and mandatory PostgreSQL/Docker dependencies have been removed or disabled. These are implementation changes, not proof of a live independent global mesh.

This contract sets the permanent architecture and isolation rules. It does not claim that every legacy module has already been removed or that the live public mesh has already passed independent accreditation.