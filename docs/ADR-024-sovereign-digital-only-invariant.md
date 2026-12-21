# ADR-024 — Sovereign digital-only architecture invariant

- **Status:** Accepted architectural constraint; implementation and network qualification remain in progress.
- **Date:** 2026-12-20
- **Scope:** All IAOGPT products, runtimes, federation protocols, deployment paths, audits, workflows and future changes.
- **Supersedes:** Any conflicting production interpretation of ADR-019 that treats a Linux daemon/host as an IAOGPT peer deployment requirement. ADR-019 remains historical qualification documentation only.

## 1. Single governing criterion

IAOGPT Soberana is, from its origin and at every stage, a 100% digital and decentralized system. Its architecture, execution, identity, discovery, communication, storage, task coordination, governance and recovery must remain peer-to-peer and independently controlled. No feature may introduce a centralized production authority or a mandatory Linux host/node.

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
- No operating system or device class is mandatory. Android, iOS, Windows, macOS, Linux, browser-capable devices and other compatible digital endpoints may participate when their implementation satisfies the same protocol and security contracts. Android is one optional endpoint, never the reference architecture or a prerequisite.
- Each peer owns its persistent identity, local policy, state and revocation controls.
- Peers communicate using the native libp2p federation protocol with authenticated transport, application identity binding, signed fresh challenges, explicit consent and bounded capabilities.
- Discovery records, bootstrap hints, relays and DHT entries are replaceable untrusted routing hints. None grants membership, authority or capabilities.
- Replicas count only after encrypted transfer, durable local write, a signed receipt bound to the authenticated PeerID, successful fetch verification and recovery after origin loss.
- No peer is mandatory. The mesh must continue after removal of any one peer, relay, bootstrap hint, gateway or operator-controlled service.

## 4. Transitional tooling boundary

GitHub may temporarily hold source, proposed changes, test definitions and reproducible CI evidence while IAOGPT develops its independent peer capabilities. GitHub Actions runners are ephemeral test workers only: they are not IAOGPT nodes, do not possess persistent peer identity by default, and cannot certify live remote replication.

A green workflow, artifact, Pages publication, container image or static web deployment proves only the exact operation it performed. It does not prove peer admission, persistent availability, replication, worldwide operation or sovereignty.

Transitional tooling must not be embedded as a mandatory runtime dependency. The eventual exit criterion is that peers can discover, authenticate, exchange state, route work, replicate and recover without GitHub or another central control plane.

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

The current repository still contains legacy HTTP-based discovery paths, including omega/federation_discovery.py (GitHub repository search and raw-content manifest fetch) and omega/peer_gossip_supervisor.py (HTTPS announcement/discovery adapters). Their presence means the repository has not yet completed the invariant at runtime. They are not acceptable evidence of sovereign peer discovery, and must be replaced or isolated by independently operating native peer-to-peer discovery and signed peer exchange. This ADR does not claim those paths have already been removed.

## 9. Current status

This ADR establishes the single governing architectural constraint. It does not claim that the independent mesh is already operational. The next implementation priority is to complete and qualify native libp2p peer-to-peer replica auditing and recovery on independently controlled digital endpoints, then prove the same mesh continues without GitHub.
