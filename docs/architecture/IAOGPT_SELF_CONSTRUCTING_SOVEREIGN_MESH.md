# IAOGPT Self-Constructing Sovereign Mesh — Execution Contract

Status: normative implementation contract; **not** a claim that the worldwide mesh or independent replication is already operational.

This contract turns the permanent sovereign decentralization invariant into an incremental, testable mesh-construction program. It is additive: existing discovery, audit, build, and recurring workflows MUST remain enabled and MUST NOT be cancelled, replaced, or reconfigured by this work.

## 1. Objective

IAOGPT must progressively construct and maintain its own peer-to-peer mesh over the open public Internet. The mesh is formed by independently operated digital peers that can discover one another, authenticate identities, exchange signed protocol messages, explicitly consent to scoped participation, replicate encrypted content, and recover content from surviving peers.

"Use the open Internet worldwide" means interoperable communication with reachable, compatible endpoints whose operators have opted in. It does not mean scanning or controlling arbitrary devices, bypassing access controls, consuming third-party resources without permission, or claiming that every Internet host is available.

## 2. Sovereignty invariants

The existing `docs/architecture/IAOGPT_SOVEREIGN_DECENTRALIZATION_INVARIANTS.md` remains authoritative. This contract MUST NOT weaken it.

- No central coordinator, API, database, registry, DNS zone, provider, hosted relay, operator, repository, or single bootstrap peer may become indispensable.
- GitHub and GitHub Actions remain temporary source/CI/evidence infrastructure only. They are not mesh peers, runtime, scheduler, membership authority, trust root, or replication authority.
- Cloudflare, Vercel, Render, mandatory Linux hosts, SSH-operated hosts, and paid hosting are not required sovereign dependencies.
- Each peer owns its persistent Ed25519 identity and private keys. Keys never leave the peer's control.
- Discovery and transport authentication are not consent, membership, trust, or capability grants.
- Every admission and capability grant is scoped, explicit, signed, time-bounded, and revocable by the receiving peer.
- Public bootstrap peers are replaceable first-contact hints only; they are excluded from independent-peer, quorum, replication, and recovery counts.
- No peer-supplied code is executed. Software changes are proposals until independently validated and accepted through the repository's normal review and CI process.
- Every claim is evidence-bound. Missing evidence remains missing; CI success is not production or worldwide-autonomy proof.

## 3. Mesh construction lifecycle

Every peer runs the same deterministic, locally enforceable lifecycle. Progress is monotonic only when the evidence for the next state is present; a timeout, expiry, revocation, or failed verification returns the peer to a lower state without granting privileges.

1. **Discover:** collect bounded candidate hints from Kademlia DHT, authenticated peer exchange, local discovery where available, operator-provided multiaddresses, and optional privacy-preserving transports. DHT/gossip data is untrusted.
2. **Classify:** parse and classify TCP, QUIC, WebSocket, WebTransport, WebRTC-direct, circuit-relay, and Tor multiaddresses. Preserve unsupported addresses as pending transport work rather than silently discarding them or calling them failed peers.
3. **Connect:** attempt bounded, rate-limited outbound dials over transports actually implemented by the local libp2p stack. Do not claim a transport is supported merely because an address parses.
4. **Authenticate:** bind the live libp2p connection to the expected Peer ID; complete a fresh challenge-response that is signed by the peer's persistent Ed25519 application identity; enforce expiry, nonce uniqueness, replay protection, and key-rotation continuity.
5. **Request consent:** exchange a versioned, signed offer describing the exact protocol, capabilities, resource limits, storage quota, retention, data classes, expiry, and revocation semantics. Both peers sign the resulting consent. No implicit enrollment.
6. **Admit locally:** each peer independently verifies and stores the remote consent receipt and its own local authorization decision. No remote peer or central service can override local policy.
7. **Exchange:** exchange only versioned, schema-validated, size-bounded, signed application messages. Reject unknown message types, invalid signatures, stale sequence numbers, replay, and unauthorized capabilities. No remote code execution.
8. **Replicate:** transfer owner-authorized encrypted, content-addressed manifests and shards. Count a replica only after the independent receiver durably stores the exact ciphertext and returns a signed receipt bound to Peer ID, manifest digest, shard index, ciphertext digest, retention promise, and operation nonce.
9. **Verify recovery:** restart the remote peer, verify the receipt and stored bytes, make the source unavailable, retrieve the content from the independent peer, and verify the recovered digest after owner-authorized decryption.
10. **Heal and expand:** use admitted peers to exchange signed peer hints and provider records; retry through independent paths with bounded backoff; expire stale records; preserve local state through partitions; and never elevate an unverified candidate based on gossip volume.
11. **Improve safely:** convert measured failures into deterministic improvement proposals, tests, and reviewable patches. Do not let discovery observations directly rewrite source code or grant capabilities.

## 4. Required peer-state model

The implementation MUST keep these states distinct in storage, APIs, metrics, and reports:

- `DISCOVERED_UNVERIFIED`
- `TRANSPORT_CONNECTED`
- `IDENTITY_AUTHENTICATED`
- `INDEPENDENT_OPERATOR_ATTESTED`
- `CONSENT_PENDING`
- `CONSENTED`
- `ADMITTED_SCOPED`
- `APPLICATION_CHANNEL_VERIFIED`
- `REPLICA_RECEIPT_VERIFIED`
- `REMOTE_RESTART_VERIFIED`
- `SOURCE_LOSS_RECOVERY_VERIFIED`
- `EXPIRED`, `REVOKED`, or `QUARANTINED`

A peer may not skip states. An authenticated transport connection MUST NOT be persisted or counted as an admitted mesh member. Candidate address persistence MUST be separate from authenticated-peer persistence and from consent/membership state. Bootstrap peers MUST remain separately classified.

## 5. Distributed operation and resilience

- Kademlia DHT and peer exchange are discovery mechanisms, not authorities. Use multiple independently sourced hints and learn additional peers from authenticated, consented participants.
- Use direct connections when available; use circuit relay, WebRTC hole punching, or Tor only as optional transport paths where the implementation and peer policies support them. A relay is a transport forwarder, never an identity or membership authority.
- Keep the mesh useful when any one peer, bootstrap hint, repository, CI runner, domain, or transport is unavailable.
- Use signed gossip with bounded hop count, expiry, deduplication, per-peer quotas, and deterministic conflict resolution.
- Persist peer identity, consent receipts, manifests, and local state with crash-safe atomic writes and integrity checks.
- Apply backpressure, rate limits, resource quotas, abuse controls, and revocation propagation without creating a central control plane.
- BFT/quorum features remain disabled or explicitly experimental until the number of independently controlled, consented peers and failure domains required by the protocol is actually evidenced. Multiple processes or IP addresses do not prove independent operators.

## 6. Autonomous cycle contract

Each existing public discovery cycle may continue to perform read-only discovery and produce observations. As implementation matures, the mesh cycle should produce a separate, signed stage report with:

- source commit, protocol/schema version, cycle ID, timestamps, and bounded observation window;
- candidate counts by transport family and explicit reasons for unsupported/unreachable paths;
- counts and evidence references for each peer state above;
- consent signatures and expiry/revocation status, without exposing private keys or sensitive payloads;
- application-message receipts, replica receipts, remote restart evidence, and source-loss recovery proof;
- under-replication and degraded-state reasons;
- proposed next actions with explicit indication of whether they are observations, tests, code proposals, or accepted changes.

A recurring workflow may trigger a disposable observation or validation process, but it MUST NOT be described as a continuously running sovereign peer. The peer runtime must eventually operate independently of GitHub scheduling and ephemeral runners.

## 7. Evidence gates

### Gate A — multi-transport discovery and truthful classification
- Unit tests for every supported multiaddr family, malformed addresses, duplicate addresses, private/loopback/link-local addresses, and unsupported transport handling.
- Public observations show which transport was actually dialed and the exact result.
- Candidate discovery never changes membership or capability state.

### Gate B — identity and bilateral consent
- At least two independently controlled peers with persistent identities.
- Fresh bidirectional Ed25519 challenge-response bound to the live libp2p connection.
- Both sides sign scoped, expiring, revocable consent.
- Negative tests cover replay, stale nonce, wrong Peer ID, key substitution, expired consent, revocation, and capability escalation.

### Gate C — application federation
- Authenticated peers exchange signed application messages over a versioned protocol.
- Both sides persist and verify message receipts and sequence/fencing data.
- No code execution or privilege transfer occurs.

### Gate D — independent durable replication
- The receiver stores encrypted content durably and signs a receipt bound to the exact bytes and operation.
- Receiver restart proves the bytes and manifest remain available.
- Two operators separately attest control of their endpoints and storage.

### Gate E — source-loss recovery
- Source peer is made unavailable, not merely skipped in a local test.
- A different independently operated peer serves the manifest and ciphertext.
- The owner recovers the original content and verifies the expected digest.
- Evidence is independently verifiable offline and binds the software commit, peer identities, consent, receipt, restart, source-loss event, and recovered digest.

### Gate F — independence from transitional infrastructure
- Existing peers continue exchanging and recovering data when GitHub Actions, GitHub Pages, bootstrap hints, or any one relay/provider are unavailable.
- No mandatory central API, directory, hosted database, or single operator is introduced.
- The test runs on supported endpoint platforms without making Linux the mandatory sovereign runtime.

No gate may be declared passed by loopback-only tests, a green CI badge, candidate counts, bootstrap connectivity, a GitHub artifact, or an unverified self-reported peer claim.

## 8. Current measured baseline (2026-12-21 cycle)

The latest public P2P discovery observation on commit `760dee312a824db0daba9181881efb0f868e23d8` recorded:

- 161 DHT candidates, all `DISCOVERED_UNVERIFIED`;
- 3 authenticated libp2p transport connections and 1 connected bootstrap;
- 0 persisted authenticated peer connections;
- 0 enrollment, 0 capabilities, and no application-message exchange;
- TCP-only probe scope, with 1,143 advertised addresses outside the supported TCP probe path;
- the follow-on evidence handoff created proposals only and did not modify source code or create a PR;
- the recurring replica audit reported 0 audited/authenticated/consented/verified peers and `replicationVerified=false`.

This is real public discovery and transport-authentication evidence, not proof of a functioning cooperative mesh, remote durable replication, source-loss recovery, or worldwide autonomy.

## 9. Implementation sequence

The work MUST proceed additively and preserve existing recurring cycles:

1. Separate candidate, authenticated-transport, consent, admitted-peer, and replica ledgers; add migration-safe tests so candidates cannot be treated as persisted trusted peers.
2. Implement transport-aware dialing for the transports actually supported by the selected libp2p implementation; publish exact support/unsupported evidence.
3. Implement the signed challenge-response and bilateral consent protocol, including expiry and revocation.
4. Implement signed application messaging and peer exchange restricted to admitted peers.
5. Connect the existing encrypted shard store and receipt verifier to the live peer protocol.
6. Implement remote restart and source-offline recovery qualification with two independent operators.
7. Add optional Tor/WebRTC/relay paths without making any of them mandatory or authoritative.
8. Prove operation and recovery when GitHub and bootstrap infrastructure are absent.

Each step requires focused tests, full relevant CI, and truthful evidence before the next step is reported as complete. A draft PR or architecture contract is not implementation completion.

## 10. Non-regression rule

All changes MUST be additive, branch-isolated, and compatible with currently scheduled workflows. Do not edit cron schedules, concurrency groups, cancellation settings, existing recurring workflows, or the current main runtime as part of this contract. Do not stop, cancel, or restart existing cycles. If an implementation cannot be proven safe without changing an active workflow, isolate it in a separate opt-in workflow and leave the existing cycle untouched.
