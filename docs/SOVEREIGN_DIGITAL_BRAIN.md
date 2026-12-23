# IAOGPT Sovereign Digital Brain — V1

## Purpose

The sovereign digital brain is a cognitive kernel owned by each participating
IAOGPT node. It composes local perception, epistemic assessment, append-only
memory, and reviewable planning proposals. Nodes do not depend on a central
brain, coordinator, model vendor, or GitHub service to own their state.

## V1 data path

1. **Perceive:** the existing libp2p runtime records a peer-admission observation
   only after the existing bilateral signed-admission protocol succeeds.
2. **Assess:** the local `SovereignEpistemicEngine` distinguishes unverified,
   single-source, corroborated, multi-source, and contested evidence.
3. **Remember:** the brain writes a local append-only event and stores bounded
   proposal records in its own SQLite state directory.
4. **Plan:** callers may create bounded proposals referencing an evidence claim.
   Proposals are quarantined and explicitly non-executable.
5. **Review:** promotion is not implemented in V1. A future protocol must verify
   independent peer identities, signatures, policy compatibility, revocation,
   and a fault-tolerant quorum before any narrowly scoped capability is granted.

## Mandatory sovereign evolution: replication, self-improvement, expansion

These are core product requirements for the brain's evolution, not optional
features. V1 does **not** claim they are implemented.

### 1. Autonomous self-replication

- A node must be able to package and reproduce its own approved software and
  configuration state on independently operated compatible nodes.
- Every replica must verify signed manifests, content hashes, software
  provenance, policy version, and state-integrity proofs before joining.
- Replication must be peer-to-peer and resumable; no master node, central
  registry, single hosting provider, or GitHub service may be required.
- A replica starts in a restricted state, establishes its own cryptographic
  identity, and must complete bilateral admission before exchanging protected
  state or receiving scoped tasks.
- Replication must never copy private keys or silently duplicate node identity.
  Each replica generates and controls its own identity and secrets.
- Recovery and replication must preserve append-only evidence, detect
  conflicting histories, and verify restored shards against independent proofs.

### 2. Autonomous self-improvement

- Nodes continuously identify capability gaps from local telemetry and
  corroborated peer evidence, then generate bounded, auditable proposals.
- Proposed changes must be reproducibly built and tested in isolation, checked
  against signed policy and security invariants, and evaluated by independent
  peers before activation.
- Improvement history is append-only: proposal, evidence, tests, approvals,
  activation, rollback, and outcome are independently verifiable.
- No node may unilaterally rewrite its trust policy, identity, authorization
  rules, or safeguards. Failed, disputed, or unverified changes remain
  quarantined; rollback must be possible without a central operator.
- Model or code updates must be optional inputs, never a mandatory external
  model-provider dependency. Generated code is data until independently
  validated and explicitly authorized by the distributed policy.

### 3. Autonomous self-expansion

- Nodes discover compatible peers and useful public resources through open,
  interoperable Internet protocols, including libp2p transports where available.
- Discovery is not admission: peer identity, signed bilateral consent, policy
  compatibility, rate limits, abuse controls, and revocation are required.
- Expansion may add independently owned compute, storage, knowledge sources,
  and network paths, with provenance and health evidence for each resource.
- The network must tolerate partitions, churn, malicious peers, and provider
  outages; no single peer or service may be required for coordination.
- Public Internet access must be bounded by local policy, robots/terms,
  privacy, legal restrictions, resource budgets, and safe protocol handling.
  “Use the open Internet” does not mean unrestricted scanning, access, or
  execution on third-party systems.

### Distributed activation and acceptance gates

- Replication, improvement, and expansion are separate state machines with
  explicit proposal, verification, quorum, activation, and rollback states.
- Any state-changing action requires cryptographic provenance, independent
  peer validation, policy compatibility, and a fault-tolerant authorization
  protocol; quorum must not be simulated by multiple identities controlled by
  one runtime.
- Read-only discovery and evidence gathering may proceed without activation
  authority. No code execution, capability grant, or remote task dispatch is
  enabled merely by discovering a peer or generating a proposal.
- Acceptance requires reproducible tests across at least two independently
  operated persistent nodes, with signed transcripts, distinct identities,
  real peer-to-peer exchanges, restart/recovery evidence, and verified state
  integrity. CI-only or loopback tests are not proof of a live decentralized
  network.
- These capabilities must be failure-isolated and must not cancel, pause,
  reschedule, or alter existing IAOGPT cycles.

## Sovereignty invariants

- Every node owns its own brain and epistemic state.
- Discovery is not trust; only the existing bilateral admission path is recorded
  as an authenticated peer event.
- No node may unilaterally promote a proposal or grant itself remote authority.
- No proposal is executed, no remote code is run, and no capability is granted.
- Only an explicit read-only capability vocabulary is accepted in proposals.
- Brain telemetry and bookkeeping are best-effort and must not stop federation
  cycles if local cognitive storage is unavailable.
- No scheduler, cron interval, concurrency group, cancellation policy, or
  existing cycle timing is changed by this component.
- No Cloudflare, external model provider, central API, or paid infrastructure
  is introduced.

## What V1 does not prove

This is a local cognitive kernel, not a completed global intelligence mesh.
V1 does not provide automatic world-wide Internet crawling, cross-node memory
consensus, distributed model inference, Byzantine quorum implementation,
automatic self-modifying code, autonomous self-replication, autonomous
self-improvement activation, autonomous self-expansion, or persistent global
availability. It does not claim that independent public peers are currently
connected. These capabilities require separate protocols, real independent
persistent runtimes, and reproducible multi-node evidence.

## Acceptance checks

- Unit tests cover local perception, persistence metadata, bounded read-only
  planning, unknown claims, and the non-execution invariant.
- Existing federation runtime reports brain status through a failure-isolated
  telemetry call. A brain storage error must not terminate the federation cycle.
- CI must pass on the PR head before merge.
- Real-world decentralization claims require evidence from independent,
  persistent nodes, not an ephemeral CI runner.
