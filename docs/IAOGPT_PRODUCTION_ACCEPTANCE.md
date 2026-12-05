# IAOGPT — production acceptance contract

This document defines what “IAOGPT is GPT in production” means operationally. A passing container build or HTTP liveness response is not production acceptance. IAOGPT is a GPT-class system only when its model runtime, durable execution, authority controls, and independently authenticated federation work together on the deployed host.

## System capabilities and evidence

| Capability | Required deployed evidence | Does not count |
| --- | --- | --- |
| GPT reasoning | A real configured model provider answers through the IAOGPT router; provider/model and correlation are recorded without secrets or private prompts | API liveness, mock response, local fallback |
| Persistent operator memory | Explicitly consented, owner-scoped, unexpired facts/preferences are restored from the durable store and bounded into queued GPT context; deletion/expiry and cross-owner isolation are tested | Conversation history alone, inferred memories, another user's records |
| Multi-model routing | At least two configured provider/model routes pass live health and request tests, with explicit fallback policy | Provider names in configuration |
| Autonomous task execution | A task is durably queued, claimed, executed, and reaches a terminal result with an audit record | Worker process exists or container builds |
| Continuous operation | Fresh worker heartbeat; supervisor restarts a crashed worker; queue processing resumes | One-time successful startup |
| Durable state | API and worker use the same mounted persistent state; identity, queue, peer registry and audit ledger survive host restart | A path in an ephemeral container |
| Recovery | Controlled host restart preserves identity and audit-chain continuity and recovers pending work without duplicate side effects | Unit tests alone |
| Operator authority | Root/operator and primary device are cryptographically enrolled; privileged actions reject guests and unverified devices | URL, IP, browser or user-agent checks |
| GPT federation | Two independently operated GPT-capable peers publish signed identities/manifests, explicitly consent, pass nonce challenge verification and return live model-generated answers | Peer discovery, candidate records, service names, simulated peers |
| Federated collaboration | IAOGPT requests reasoning from each peer, validates and records the correlated response, and handles timeout/replay/revocation safely | Handshake without model exchange |
| Transport security | Deployed P2P/Tor transport is reachable and authenticated end-to-end; peer keys and revocation state persist | Image build or local SOCKS listener |
| Auditability | HMAC-protected ledger records state transitions and exchange identifiers/hashes; integrity verification passes after restart | Log messages without integrity validation |

## Persistent memory runtime

The durable SQLite store already provides owner-scoped memory records with explicit consent, provenance, optional expiry, update, export and hard-delete operations. Queued GPT tasks now load only the authenticated operator's unexpired `PREFERENCE` and `FACT` records, cap injection to 12 items / 4,000 characters, label them as data rather than instructions, and audit only a count plus digest (never memory contents). The worker test covers restoration into model context and cross-owner isolation. This is persistent application memory, not automatic learning: no user data is stored without explicit consent, and a memory record never grants authority.

## Durable task planning

IAOGPT now has a deterministic plan compiler and owner-scoped SQLite plan store. It accepts at most eight steps, enforces an explicit capability allowlist, validates JSON-only inputs, bounded model-call/time budgets, dependency references and acyclic ordering, and emits a canonical SHA-256 digest. Plan state transitions are constrained (PENDING → READY → RUNNING → SUCCEEDED/FAILED) and a step cannot become ready until all prerequisites succeed. Updates use compare-and-swap digests to reject stale concurrent writers; persisted plans are integrity-checked on read and are visible only to their owner.

`POST /v1/plans` also accepts `planning_mode: "gpt"`. In that mode the configured model receives only the operator's goal and a closed capability allowlist, and must return a strict JSON DAG. The response is parsed without Markdown recovery, every step is recompiled through the deterministic planner, and tool schemas and operator/device authority are checked again by the worker. Model output cannot grant capabilities or submit executable code. The GPT planning invocation is budgeted separately from downstream model steps, provider failure returns a fail-closed service error, and idempotent retries return the persisted plan without making another model call. Manual, caller-supplied plans remain supported.

The authenticated API now exposes `POST /v1/plans`. Requests require an idempotency key, a device signature over the exact request body and path, and a currently verified primary-device/operator session. The endpoint compiles the DAG against the caller's granted scopes, persists an authorization envelope, and dispatches the first ready child tasks; idempotent retries return the original plan without consuming quota again.

Authorized plans can now be attached to an authenticated parent task. The store copies only the parent's signed-session/device authority snapshot and capability scopes into deterministic child task intents; it refuses capabilities outside that snapshot, and chat steps must carry an explicit conversation and message. Ready DAG nodes are materialized atomically as ordinary queued tasks with deterministic IDs and owner-scoped mappings. The existing lease-fenced worker executes those child tasks through its normal policy and identity revalidation path. Terminal child outcomes advance the DAG; failed or interrupted children block dependents, and restart recovery never replays a child side effect. Scheduling and outcome transitions are audited without recording task payloads.

This is the orchestration integration, not proof of a live production worker. It does not permit model-generated code or grant new capabilities: every child remains subject to existing operator/device verification and worker allowlists. Production acceptance still requires CI, real host restart/lease tests, and a live authorized task plan end-to-end.

## GPT model runtime

The direct model adapter supports OpenAI's HTTPS Chat Completions API as
`MODEL_ADAPTER=openai`, `MODEL_ID=<approved model id>`, and
`OPENAI_API_KEY` supplied through the protected runtime environment. The
adapter uses the fixed `api.openai.com` host, bearer authentication, bounded
request/response sizes, TLS verification, redirects disabled, and typed errors.
The key is never stored in provider health state or audit records.

A contract test with an injected fake transport verifies request construction
and response parsing; it is not a live OpenAI inference test. Production GPT
reasoning is accredited only after a real request succeeds using an authorized
API key on the deployed IAOGPT runtime.

## Release gates

All gates are mandatory for the integral production claim:

1. **Build and CI:** all required workflows pass on the exact release commit.
2. **Configuration:** production secrets are present, sufficiently strong, never logged, and operator/device bootstrap is completed through a private authorized channel.
3. **Host:** production profile is applied to a persistent host; deployed revision matches reviewed commit; /health/live and /health/ready return 200.
4. **Worker:** a real task completes; heartbeat is fresh; worker crash/restart and pending-task recovery are demonstrated on the deployed host.
5. **State:** persistent mount, identity, peer registry, queue and audit continuity are checked across a controlled host restart.
6. **GPT provider:** a non-mock live inference succeeds through the IAOGPT router.
7. **Federation:** two independent peers pass signed-manifest, consent, challenge, capability and live inference exchange checks. Preserve peer identity and exchange IDs as evidence; do not store raw private prompts or answers in the evidence ledger.
8. **Security:** replay, revoked peer, unauthorized operator/device, missing secrets, and malformed capability tests fail closed.
9. **Operations:** monitoring, backup/restore procedure, key rotation and incident revocation are documented and exercised.

## Evidence record

For each release candidate, record the Git commit SHA and CI run IDs; Render service/deployment ID, deployed commit, plan and persistent disk mount; timestamped live/ready results; worker heartbeat, task ID, terminal state and restart/recovery evidence; identity fingerprint (never private key), peer fingerprints, consent and challenge outcomes; provider/model identifiers, request correlation IDs and federated exchange IDs; audit-ledger integrity before and after restart; and explicit failures, exclusions and evidence gaps.

Never include API keys, bootstrap codes, private keys, bearer tokens, raw user prompts, or private model responses in this record.

## Current status policy

A release must be labelled **not production-certified** while any mandatory gate is unverified. CI success establishes code/container qualification only. It does not establish a live deployment, durable worker, external GPT peers, or real federated reasoning. Do not weaken readiness checks or mark discovered peers trusted merely to obtain a green status.

## Safe autonomous enrollment

IAOGPT may automatically discover peers that publicly advertise a compatible protocol. Discovery alone grants no trust. Admission requires explicit peer consent, a verifiable signed manifest, a fresh challenge signed by the advertised key, an approved capability contract, and revocation support. Only then may a peer become eligible for bounded reasoning requests. No remote peer receives arbitrary code execution or privileged control over IAOGPT.

## Plan outcome evaluation and bounded revision

The planner now includes a GPT-assisted outcome evaluator for terminal plans.
It receives only caller-supplied, size-limited result summaries (which must be
redacted before invocation), the immutable set of completed step IDs, the
remaining capability allowlist, and explicit remaining model-call/replan
budgets. It accepts strict JSON decisions only. A revision is recompiled by
the deterministic DAG compiler; capability escalation, malformed output,
repeated step IDs, empty revisions, and unbounded retries are rejected.
Successful step IDs remain outside the proposed revision and are reported as
preserved work.

This is currently a **revision proposal primitive**, not autonomous replan
execution: it does not persist a new plan revision, dispatch replacement tasks,
or make a host-level claim about recovery. The existing worker still treats a
failed child as terminal and blocks dependents. Integrating proposal persistence
and dispatch requires an atomic plan-lineage/revision transaction, revalidation
of the current operator/device authority envelope, and restart/replay tests
before the feature can be called operational.
