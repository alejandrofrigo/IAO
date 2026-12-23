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
automatic self-modifying code, or persistent global availability. It does not
claim that independent public peers are currently connected. These capabilities
require separate protocols, real independent runtimes, and reproducible
multi-node evidence.

## Acceptance checks

- Unit tests cover local perception, persistence metadata, bounded read-only
  planning, unknown claims, and the non-execution invariant.
- Existing federation runtime reports brain status through a failure-isolated
  telemetry call. A brain storage error must not terminate the federation cycle.
- CI must pass on the PR head before merge.
- Real-world decentralization claims require evidence from independent,
  persistent nodes, not an ephemeral CI runner.
