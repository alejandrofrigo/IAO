# IAOGPT — Five permanent criteria

**Status: immutable constitutional and engineering contract.** These five criteria apply to every IAOGPT component, peer, protocol, runtime, workflow, release, autonomous action, and future modification. They are acceptance conditions, not marketing claims or optional roadmap goals.

The fifth criterion protects the permanence of the first four. A change that weakens, bypasses, or silently redefines any criterion is invalid and MUST be rejected by the sovereign change-control process.

## The five criteria

### 1. Total decentralization — `IAOGPT_CRITERION_DECENTRALIZED`

IAOGPT MUST remain a 100% digital and 100% decentralized system. No central authority, mandatory server, provider, platform, operating system, repository, coordinator, bootstrap peer, relay, registry, scheduler, or single operator may be indispensable for identity, discovery, execution, coordination, communication, storage, replication, verification, or recovery. Peers have symmetric standing; temporary coordination never creates permanent hierarchy. A component that requires a central dependency MUST be optional and isolated from the sovereign trust path.

### 2. Flexibility and interoperability — `IAOGPT_CRITERION_FLEXIBLE`

IAOGPT MUST adapt to heterogeneous peers, devices, operating systems, programming languages, transports, protocols, network conditions, and available resources. It MUST prefer open, documented, interoperable interfaces and capability negotiation. No peer may be required to install IAOGPT or replace its native platform merely to be considered for compatible, consent-based participation. Unsupported capabilities MUST degrade explicitly rather than be fabricated.

### 3. Operational autonomy — `IAOGPT_CRITERION_AUTONOMOUS`

IAOGPT MUST autonomously discover, evaluate, schedule, execute, supervise, checkpoint, resume, recover, and redistribute work when resources, connectivity, and permissions permit. Loss of one peer or service MUST NOT transfer sovereign authority to a central fallback. Actions affecting another operator, their resources, data, or capabilities require that operator's explicit, scoped, revocable cryptographic consent. Autonomy never means bypassing consent, safety boundaries, or truthful evidence.

### 4. Continuous self-evolution — `IAOGPT_CRITERION_SELF_EVOLVING`

IAOGPT MUST continuously detect limitations, formulate improvements, create changes, test them in isolation, validate security and compatibility, promote only validated changes, measure runtime effects, automatically roll back regressions, and retry safely. Proposals, quarantined patches, green CI, or generated code alone do NOT constitute completed self-evolution. Activation requires policy compliance, reproducible evidence, and any required distributed authorization. Failed or unverified changes MUST NOT be promoted.

### 5. Permanence and non-regression — `IAOGPT_CRITERION_IMMUTABLE`

The first four criteria are permanent and MUST NOT be removed, weakened, made conditional, or traded for convenience, performance, growth, compatibility, or deployment speed. Every change MUST preserve or strengthen all five criteria. The repository's invariant guard and release gates MUST reject a change that removes this contract or its required enforcement. Changes to the wording may clarify the criteria but MUST NOT reduce their meaning or protection. No autonomous agent, maintainer, peer quorum, CI workflow, or external service may silently waive these constitutional requirements.

## Mandatory change-control and activation rules

- Every pull request and autonomous proposal MUST be evaluated against all five criteria.
- A detected conflict MUST fail the invariant gate; it MUST NOT be downgraded to a warning or silently bypassed.
- New functionality MUST be opt-in for resource contribution and external participation, with consent bound to identity, scope, and freshness.
- Self-evolution MUST follow detect → propose → isolate → test → validate → authorize → activate → observe → rollback/retry. No unvalidated live activation.
- CI checks validate repository contracts and code behavior only. They do not prove global decentralization, persistent runtime, independent operators, live peers, durable remote replication, or uninterrupted availability.
- Operational reports MUST separate implemented behavior, automated test evidence, external prerequisites, and production evidence. Unknown or missing evidence MUST remain NOT_ATTESTED/BLOCKED, never PASS.
- Existing schedules and workflows MUST NOT be cancelled as a side effect of enforcing these criteria. New checks use non-cancelling concurrency and remain additive.

## Autonomous change decision

`omega/autonomous_change_decision.py` is the deterministic policy decision engine used by `.github/workflows/iaogpt-autonomous-self-review.yml`. It binds each decision to the pull-request event head SHA and the GitHub comparison head SHA, validates repository/PR/base metadata and changed paths, and emits a machine-readable decision artifact.

- Bounded, non-destructive changes outside protected policy, security, workflow, infrastructure, deployment, and dependency paths receive `IAOGPT_AUTONOMOUS_APPROVED_FOR_TECHNICAL_GATES`. This is IAOGPT's autonomous policy decision to continue through mandatory technical CI, not merge approval.
- Changes to protected paths, removals, and renames receive `IAOGPT_REQUIRE_FEDERATED_AUTHORIZATION` and fail closed until verifiable federated quorum evidence is integrated. The engine does not invent that evidence.
- Invalid or incomplete event/comparison metadata receives `IAOGPT_DECISION_BLOCKED`.
- The policy engine is checked out from the trusted PR base, not executed from the candidate revision. Candidate code is not run by the decision job.
- Routine bounded changes do not require a human reviewer. GitHub branch protection remains an external transitional merge constraint; the decision engine does not impersonate a GitHub review, bypass protections, or activate production code.
- This first stage is a deterministic, auditable policy engine, not a claim that an LLM has semantic understanding or that IAOGPT is already independent of GitHub. Federated authorization verification and non-GitHub governance remain required evolution steps.

## Persistent autonomous kernel

`omega/autonomous_kernel.py` is the runtime lifecycle nucleus. The API runtime starts it automatically unless `IAO_AUTONOMOUS_CORE_ENABLED=false`. It reconciles interrupted tasks before starting the worker, supervises the worker and the GPT-guided `SelfEvolutionEngine`, and reactivates either loop if it exits unexpectedly. Lifecycle events are persisted in the local continuity journal. The outer runtime supervisor remains responsible for restarting the whole API process after a process or host failure.

The evolution engine is wired through the existing `omega.self_evolution_runtime.build_engine`: it observes runtime/federation evidence, plans bounded actions, stages candidate repairs in quarantine, runs isolated qualification, requests peer-quorum promotion and writes a signed activation request. The dedicated `omega.activation_supervisor` consumes that request and performs health-checked activation/rollback in the peer runtime. No model-generated source is executed directly by the kernel.

**Current boundary:** worker recovery and evolution-loop reactivation are implemented as runtime behavior; candidate repair staging and peer-authorized activation reuse existing guarded components. This does not yet prove the kernel restarts an unavailable host, that Docker-based isolated tests are available in every runtime, that a peer quorum exists, or that an activated release is globally deployed. Those require the outer supervisor, persistent resources, independent peers, and live evidence.

## Enforcement

`tools/check_sovereign_invariant.py` validates the presence of this five-criterion contract together with the existing sovereign architecture baseline. `.github/workflows/sovereign-invariant-guard.yml` runs that guard for relevant pull requests and pushes, on its existing schedule, and on manual dispatch.

This repository-level guard is a necessary regression barrier, not a claim that all runtime capabilities are already implemented or that the global federation is accredited. Production accreditation still requires real, independently controlled peers, explicit consent, authenticated exchanges, durable remote receipts, and observed source-loss recovery.
