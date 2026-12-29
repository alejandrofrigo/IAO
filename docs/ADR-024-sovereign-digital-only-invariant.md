# ADR-024 — Sovereign digital-only architecture invariant

- **Status:** Accepted architectural constraint; implementation and network qualification remain in progress.
- **Date:** 2026-12-20
- **Scope:** All IAOGPT products, runtimes, federation protocols, deployment paths, audits, workflows and future changes.
- **Supersedes:** Any conflicting production interpretation of ADR-019 that treats a Linux daemon/host as an IAOGPT peer deployment requirement. ADR-019 remains historical qualification documentation only.

## 1. Single governing criterion

IAOGPT Soberana is, from its origin and permanently at every stage, a 100% digital and 100% decentralized system. This is an unconditional invariant for every product, module, protocol, decision, execution path, identity, discovery mechanism, communication path, storage layer, task coordination mechanism, governance process, audit, recovery path and future change. All system functions and state transitions must be implemented and carried out digitally by independently controlled peers. No centralized authority, coordinator, registry, control plane, service, provider, operator, host, or node may become mandatory for trust, execution, continuity, or recovery. No operating system or device class—including Linux or Android—may be a mandatory sovereign runtime. Physical devices and network links are only the substrate on which digital peers execute; they do not create a centralized authority or relax this invariant.

This is an invariant, not a future migration target. Temporary development infrastructure must never be mistaken for the product architecture.

## 2. Prohibited production dependencies

The following must not be required for IAOGPT peer operation, trust, admission, routing, storage, task execution or recovery:

- Linux servers, Linux hosts or Linux nodes;
- a single API, database, cloud worker, managed application host or hosting provider;
- Cloudflare Workers or any other mandatory edge/serverless intermediary;
- a central peer registry, central enrollment service, central scheduler or central evidence authority;
- GitHub, GitHub Actions, Pages, Vercel, Render, Railway, SSH deployment or container hosting as a runtime peer or network authority;
- a mandatory model provider, relay, bootstrap peer, gateway, operator or externally controlled API contract.

This list does not prohibit using ordinary developer tooling to edit, test, distribute or discuss source code. It prohibits making those tools part of the sovereign runtime or its trust model.

## 3. Permitted decentralized execution model

- Production participants are independently controlled digital endpoints that opt into the relevant network and resource permissions.
- Peers may execute on any supported digital endpoint and operating-system family; no single OS, device class, or mobile platform is mandatory. Android and other endpoints are optional peers, never centrally managed hosts or prerequisites for sovereignty.
- Each peer owns its persistent identity, local policy, state and revocation controls.
- Peers communicate using the native libp2p federation protocol with authenticated transport, application identity binding, signed fresh challenges, explicit consent and bounded capabilities.
- Discovery records, bootstrap hints, relays and DHT entries are replaceable untrusted routing hints. None grants membership, authority or capabilities.
- Replicas count only after encrypted transfer, durable local write, a signed receipt bound to the authenticated PeerID, successful fetch verification and recovery after origin loss.
- No peer is mandatory. The mesh must continue after removal of any one peer, relay, bootstrap hint, gateway or operator-controlled service.

## 4. Transitional tooling boundary

GitHub may temporarily hold source, proposed changes, test definitions and reproducible CI evidence while IAOGPT develops its independent peer capabilities. GitHub Actions runners are ephemeral test workers only: they are not IAOGPT nodes, do not possess persistent peer identity by default, and cannot certify live remote replication.

A green workflow, artifact, Pages publication, container image or static web deployment proves only the exact operation it performed. It does not prove peer admission, persistent availability, replication, worldwide operation or sovereignty.

Transitional tooling must not be embedded as a mandatory runtime dependency. The eventual exit criterion is that peers can discover, authenticate, exchange state, route work, replicate and recover without GitHub or another central control plane. The same invariant applies permanently after that exit; decentralization is not a deployment phase that can later be relaxed.

## 5. Mandatory evidence and release gates

Every change must preserve the invariant and state its evidence boundary. Production claims require independently reproducible evidence for:

1. at least two separately controlled peers with distinct persistent cryptographic identities;
2. authenticated libp2p connections and signed, fresh, consent-bearing handshakes;
3. bidirectional protocol messages bound to those identities;
4. encrypted shard transfer, durable storage and signed receipts;
5. exact fetch/hash verification after peer restart;
6. origin loss followed by successful recovery from an independent replica;
7. survival of bootstrap, relay, gateway and GitHub unavailability;
8. a larger multi-operator, multi-network mesh before any global or worldwide claim.

Unit tests, loopback tests, DHT discovery, build artifacts and ephemeral CI are lower evidence levels and must never be promoted into these claims.

## 6. Change-control rule

Any code, workflow, dependency, deployment recipe or PR that introduces a prohibited production dependency must be rejected or isolated from the sovereign runtime. Do not stop or reconfigure existing recurring work merely to apply this decision. New work must be additive, tested on its own branch, and integrated only after required checks pass.

## 7. Permanent cross-platform and transport requirements

- “Digital” describes the complete system boundary: identity, trust, discovery, communication, storage, computation, task coordination, governance, audit and recovery are software-defined and cryptographically verifiable.
- “Decentralized” means no single peer, operator, organization, network service, software vendor, operating system, hosting provider or repository is required for normal operation or recovery.
- No OS-specific path, filesystem layout, process manager, package manager, background-service API or hardware feature may be a mandatory prerequisite. Platform adapters are optional implementations of a shared protocol contract.
- Every discovery and transport implementation must declare whether it is native peer-to-peer, a replaceable routing hint, or a legacy/compatibility adapter. HTTPS repository search, a hosted API, static manifest host or CI workflow is never peer discovery authority and never proves peer reachability.
- Legacy centralized/HTTP paths must be isolated behind explicit opt-in compatibility boundaries, excluded from sovereign trust and recovery decisions, and progressively removed from sovereign execution paths. They must not silently become fallback authorities when native P2P is unavailable.
- Existing recurring work must not be stopped to perform this migration. New implementation and qualification work is additive; each change must preserve existing workflow concurrency and must not introduce cancel-in-progress true for ongoing cycles.

## 8. Known implementation debt (not sovereignty evidence)

The repository's former GitHub/HTTPS discovery and autojoin workers have now been replaced by fail-closed, no-network compatibility facades: omega/federation_discovery.py, omega/federation_discovery_controller.py, omega/federation_autojoin.py, omega/external_network.py, omega/peer_gossip_supervisor.py, omega/replica_discovery_http.py, tools/iao_federation_agent.py, tools/iao_federation_autojoin.py, tools/iao_federation_autonomy.py, tools/iao_federation_autonomous.py, and omega/federation_autonomous_hub.py. The local FastAPI adapter no longer starts those workers. The separate federation_transport module remains only as an optional direct peer transport adapter; it is not a discovery directory or authority. These source changes are subject to current CI qualification and do not prove a live independent mesh.


## 9. Current status

This ADR establishes the single governing architectural constraint. It does not claim that the independent mesh is already operational. The next implementation priority is to complete and qualify native libp2p peer-to-peer replica auditing and recovery on independently controlled digital endpoints, then prove the same mesh continues without GitHub.

## 10. Permanent decentralized-only execution policy

This section is normative and applies forever. IAOGPT has exactly one sovereign operating model: decentralized peer-to-peer federation. There is no centralized mode, centralized fallback, hosted control plane, or provider-dependent degraded mode that may acquire federation authority.

The rule applies to every path, including normal startup, degraded startup, offline recovery, onboarding, discovery, identity, trust, capability grants, task assignment, model routing, state synchronization, replication, auditing, software updates, self-evolution, and disaster recovery.

### Mandatory behavior

- Native peer-to-peer protocols are the only authority-bearing federation paths. Use authenticated libp2p transports, distributed discovery, signed gossip, bilateral cryptographic admission, peer-local policy, and peer-to-peer replicated state.
- The runtime MUST ship with no vendor-operated bootstrap host, public DHT overlay, rendezvous, hosted directory, or fixed seed list. First contact uses peer invitations, local-link discovery where supported, or addresses exchanged by existing peers; the single IAOGPT application DHT and signed peer exchange then expand discovery.
- Peer-operated relays and explicitly supplied peer addresses are optional connectivity paths only. They MUST NOT become membership authorities, trust roots, global registries, schedulers, state authorities, or recovery dependencies.
- A loss of all optional hosted services MUST leave already admitted peers able to authenticate one another, exchange data, coordinate tasks, and recover from independently held replicas.
- Any compatibility integration that needs a central API, hosted registry, cloud worker, vendor model endpoint, or single service MUST be outside the sovereign federation trust path. It may be disabled without affecting peer-to-peer federation.
- A peer may expose a model adapter only as a peer-owned optional capability. A hosted model API is never the federation's inference authority or mandatory execution dependency.
- A central-looking overlay topology is prohibited if it creates a privileged authority or single indispensable failure point. DANTE's locally selected high-degree peers are routing conveniences only; all peers retain equal protocol authority and the topology must self-rebalance after node loss.
- Local virtual agents may increase autonomous execution capacity but cannot be counted as independent operators or independent failure domains.

### Known legacy paths requiring isolation/removal

The following repository components are legacy compatibility boundaries and must remain non-networking or outside the sovereign runtime:

- `omega/federation_discovery_engine.py`: fetches and writes a node directory through GitHub raw/API endpoints and probes arbitrary public API URLs. It is not valid federation membership discovery.
- `omega/federation_registry_api.py`: registers HTTP endpoints and persists the registry through the GitHub-backed discovery engine. It is not a sovereign peer registry.
- `omega/central_coordinator.py`: forbidden legacy coordinator entrypoint; it is disabled and must remain outside every peer runtime. IAOGPT has no local/global central coordinator or central control plane.
- `omega/federation_discovery.py`, `omega/federation_discovery_controller.py`, `omega/federation_autojoin.py`, `omega/external_network.py`, `omega/peer_gossip_supervisor.py`, and `omega/replica_discovery_http.py`: legacy GitHub/HTTPS/onion directory workers replaced with no-network P2P-only facades; the native peer runtime owns discovery and admission.
- `tools/iao_federation_agent.py`, `tools/iao_federation_autojoin.py`, `tools/iao_federation_autonomy.py`, and `tools/iao_federation_autonomous.py`: legacy endpoint-feed and HTTP autojoin CLIs disabled; no URL list can create or enroll a peer.
- `omega/federation_autonomous_hub.py`: former global search/delegation hub disabled; task execution is peer-local and P2P.
- `omega/release_distribution.py`: release announcements use schema V2 with a signed publisher PeerID and package digest only; no HTTPS, GitHub or onion package URLs.
- `tools/iao_peer_package_mirror.py`: legacy HTTP/GitHub package mirror disabled; package bytes move through authenticated libp2p release streams.
- `.github/workflows/peer-release-distribution.yml` and `.github/workflows/p2p-public-discovery-evidence.yml`: CI qualification only; no GitHub Releases, scheduled public discovery, or hosted artifact publication.
- `vercel.json`, `render.production.yaml`, `fly.toml`, `compose.production.yaml`, and `.github/workflows/deploy-cloud-run.yml`: removed hosted API/legacy production recipes; they must not be reintroduced into the sovereign runtime.
- `.github/workflows/github-node-manifest.yml`, `.github/workflows/github-knowledge-service.yml`, `.github/workflows/iaogpt-discovery-federation-handoff.yml`, and `.github/workflows/iaogpt-github-node.yml`: removed hosted directory, issue-comment service, GitHub-backed candidate-feed paths, and the scheduled/dispatchable GitHub execution-node workflow. Its replacement is pull-request/manual CI qualification only.
- `.github/workflows/iaogpt-persistent-onion-deploy.yml` and `tools/deploy_persistent_onion.py`: removed SSH/hosted persistent-node deployment controller; peer runtime must be deployable by peers without a central CI deployment controller.
- `omega/adapters/model.py`, `omega/llm_router.py`, and `omega/config.py`: vendor model API adapters and arbitrary hosted gateways are removed from the sovereign router; only local loopback inference or bilaterally admitted federation peers are allowed.
- `tools/configure_pages_api.py`, `tests/test_pages_api_config.py`, and `web/api-config.js`: removed central Pages API-origin injection. The Pages workflow is now local bundle validation only and does not deploy a hosted client; peers serve their own client assets.
- `requirements.txt`, `pyproject.toml`, and `requirements-termux.txt`: no hosted model SDK, PostgreSQL driver, or Docker daemon is a mandatory core dependency.
- `omega/federation_candidate_registry.py` and `omega/federation_participant_registry.py`: process-local registries are caches/test helpers only; they are not global membership truth.

These paths MUST NOT be imported by or invoked from the sovereign peer runtime as an authority or fallback. Any remaining disabled compatibility facade is historical compatibility debt, not an operating federation component. No GitHub, HTTPS or onion HTTP directory may be enabled as a discovery fallback. Removal or isolation must be incremental, with caller analysis and tests, and must not stop existing unrelated evidence cycles.

### Permanent regression gate

Every future change touching federation or runtime startup MUST verify:
1. no central API, repository, registry, scheduler, cloud service, model provider, or operator is required;
2. no central path can silently become a fallback when native P2P is unavailable;
3. discovery results remain candidates until authenticated bilateral admission and scoped consent;
4. routing and replicated state survive loss of any one peer and every optional bootstrap/hosted service;
5. external replicas and recovery are counted only across independent failure domains;
6. all legacy paths above remain excluded until replaced by peer-to-peer implementations;
7. the Rust edge Swarm retains signed GossipSub peer announcements, origin/PeerID binding, bounded expiry, and public-address validation;
8. GitHub and HTTP directory adapters remain non-networking and cannot inject candidate records.

A static test or green CI result is only a regression check. It does not prove live decentralized operation. The runtime must separately produce signed peer evidence.

