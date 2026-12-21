# IAOGPT Sovereign Decentralization Invariants

Status: normative architecture contract. This document defines properties that every runtime, client, protocol, workflow, release, and recovery path MUST preserve. It is not evidence that an unconnected external peer exists or that production federation is already operational.

## 1. Non-negotiable system invariant

IAOGPT is a 100% digital, decentralized system. Decentralization is a permanent invariant, not a deployment mode, roadmap phase, optional feature, or marketing claim. No single operator, machine, organization, repository, provider, domain, key, or service may be indispensable for identity, execution, coordination, storage, verification, or recovery.

A component that violates these invariants MUST be isolated from the sovereign runtime and MUST NOT be represented as part of the sovereign trust path.

## 2. Prohibited mandatory dependencies

The sovereign runtime MUST NOT require:
- GitHub, GitHub Actions, GitHub Pages, or any source-code forge as a runtime coordinator, identity authority, peer registry, scheduler, or evidence oracle.
- A central API, database, DNS zone, HTTPS registry, cloud host, container registry, CI runner, or single bootstrap peer.
- Cloudflare, Vercel, Render, a mandatory Linux host, SSH operator access, or a paid hosting provider.
- A single administrator or manually operated server to admit peers, authorize replication, recover state, or approve protocol progress.

Public bootstrap peers and public DHT infrastructure MAY be used for first contact only. They MUST be replaceable, non-authoritative, and excluded from independent-peer, quorum, replication, and recovery counts.

## 3. Identity, admission, and authority

- Every peer MUST possess its own persistent cryptographic identity; private keys MUST remain under that peer's control.
- Peer identity MUST be bound to the authenticated libp2p connection and verified by challenge-bound signatures with freshness and replay protection.
- Discovery, reachability, or a valid self-signature MUST NOT imply admission, trust, capability, or storage permission.
- Admission and each capability grant MUST require explicit, scoped, revocable, signed consent from the receiving peer.
- No central allowlist or central key may override a peer's local consent or revoke its identity.
- Peer diversity MUST be assessed by independently controlled identities and failure domains, not by IP count or duplicate processes.

## 4. Transport and discovery

- Peer-to-peer communication MUST use open, interoperable protocols and authenticated end-to-end channels (libp2p; supported transports may include TCP, QUIC, WebRTC, and Tor).
- Discovery MUST be multi-source and best-effort. DHT records and gossip are untrusted hints until cryptographically verified.
- Persisted, independently authenticated peers MUST be preferred for restart recovery. Bootstrap nodes are fallback-only.
- A bootstrap outage MUST degrade discovery, not transfer authority to another central service.
- No discovered peer may be reported as connected, authenticated, consented, admitted, or verified unless the corresponding protocol evidence exists.

## 5. Storage, replication, and recovery

- Replication MUST be opt-in, scoped, encrypted, content-addressed, and verifiable.
- A replica counts only after the independent peer accepts the transfer and returns a durable, signed receipt bound to the authenticated peer identity, manifest, shard index, and ciphertext hash.
- A local copy, DHT provider record, claimed address, GitHub artifact, or CI test MUST NOT count as a remote replica.
- A production recovery claim MUST demonstrate that the source is unavailable and that a different independently operated peer supplies the manifest and ciphertext; recovered content MUST match the expected cryptographic digest after owner-authorized decryption.
- Quorum and Byzantine-fault-tolerance claims MUST state the actual independent membership and failure assumptions. A test with in-process or loopback peers is protocol testing, not external federation evidence.
- If no independent replica is available, report under-replication explicitly; never synthesize success.

## 6. Coordination, scheduling, and evolution

- No central scheduler may be required for the mesh to make progress. Peers coordinate through signed messages, replicated state, deterministic conflict rules, leases/fencing, and locally enforceable policy.
- GitHub workflows may build, test, publish source, and archive reproducible evidence while available. They MUST be disposable and MUST NOT be treated as always-on agents or sovereign coordination.
- Loss of GitHub, a bootstrap service, or any one peer MUST NOT invalidate already established peer identities, local durable state, or the ability of surviving peers to communicate.
- Software updates MUST be signed, reproducible, versioned, and independently verifiable. A single remote update source MUST NOT be able to silently replace the network's trust roots.

## 7. Mandatory evidence labels

Every status report MUST distinguish:
1. discovered candidate;
2. transport-connected peer;
3. cryptographically authenticated peer;
4. independently operated peer;
5. explicitly consented peer;
6. admitted peer with scoped capabilities;
7. durable remote replica with a valid receipt;
8. source-loss recovery verified from an independent replica.

These states are not interchangeable. Reports MUST include evidence references, peer identities in privacy-safe form, protocol version, timestamps, signatures or receipt digests, and exact failure reasons. CI green means only that the named automated checks passed.

## 8. Release gates

A change touching federation, identity, transport, coordination, or replication MUST NOT be declared production-complete until:
- unit, integration, security, replay, expiry, and malformed-input tests pass;
- two or more independently controlled peers complete signed handshakes and explicit scoped consent;
- encrypted shard transfer is accepted by a peer other than the source;
- a durable signed receipt verifies against that peer's authenticated identity;
- the source is deliberately made unavailable and a different peer supplies the data;
- recovered bytes match the expected digest;
- loss of bootstrap and GitHub runtime dependencies does not break the established peer-to-peer recovery path.

If the external peers needed for these tests are unavailable, keep the implementation in a blocked/experimental state and report the missing evidence. Do not weaken the gate to make CI green.

## 9. Operational truth

“Always decentralized” is an architectural and governance requirement; it is not a guarantee of uninterrupted global availability. A peer-to-peer network can be partitioned, offline, censored, or under-replicated. IAOGPT MUST fail transparently, preserve local state, retry through independent paths, and recover when peers return. It MUST NOT claim worldwide operation, continuous execution, independent replication, or successful recovery without direct evidence.

## 10. Change-control rule

Any proposed change that introduces a mandatory central dependency, central authority, hidden privileged operator, unilateral admission path, or CI-as-runtime assumption MUST be rejected or isolated. Changes that preserve or strengthen these invariants may be merged only after their relevant automated checks pass. This contract itself does not replace implementation, tests, or external peer evidence.
