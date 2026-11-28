# IAO–ChatGPT functional integration architecture

Status: design baseline; not a claim of deployed integration.

## Objective

Integrate external model reasoning (including OpenAI models where the operator has an authorized API account) into IAO as a replaceable, audited capability. IAO remains the system of record and policy enforcement point. This does not copy ChatGPT weights, hidden instructions, private runtime state, account memory, or identity into IAO.

## Target architecture

```text
Public IAO chat / device-authorized directives
                  |
             IAO API + auth
                  |
       durable task / conversation store
                  |
        policy + capability gateway
                  |
          model orchestration router
       /          |           \
 OpenAI API   alternate LLMs   local model
       \          |           /
        normalized response adapter
                  |
       IAO validation + audit + memory
                  |
             user response
```

## Responsibilities

- IAO owns user identity, device-bound authority, task lifecycle, persistence, audit, tool permissions, and final policy decisions.
- The model provider generates candidate reasoning or content only. It never receives IAO signing keys, operator credentials, unrestricted shell access, or authority to enroll peers.
- A provider adapter translates IAO's internal request into the provider's documented API and normalizes the response.
- The router selects providers by configured allowlist, task class, privacy policy, health, latency, and cost budget. Failover is bounded and idempotent.
- Every external model call records provider/model identifier, request correlation ID, timing, token usage when supplied, outcome, and policy decision. Secrets and private prompt content are excluded from ordinary logs.
- Model output is untrusted input. Tool calls must be separately authorized by IAO's policy gateway; model text cannot grant itself capabilities.

## OpenAI connection

Use the official OpenAI API over HTTPS with an operator-provisioned API key stored only in the production secret manager. Configure an explicit model identifier, request timeout, bounded retries, per-task token/cost limits, and a circuit breaker. Do not scrape or automate the ChatGPT consumer web UI, reuse ChatGPT session cookies, or claim access to ChatGPT's private internal runtime.

Initial adapter scope: text generation / responses only. No privileged tools, remote code execution, or automatic policy mutation. Keep provider integration behind an interface so other vendors or a local model can replace it.

## Reliability and security gates

1. Provider unavailable: IAO remains available; route to another approved model or return a clear degraded response.
2. Timeout: bounded timeout and retry with idempotency/correlation; no unbounded loops.
3. Provider output: validate schema, size, content type, and policy before persistence or tool execution.
4. Data minimization: redact secrets and sensitive fields; define which conversation data may leave the IAO boundary.
5. Human approval: required for privileged device commands, key rotation, peer authorization, deployment, and destructive operations.
6. Audit: immutable event chain records model invocation and outcome without storing API keys or unnecessary private content.
7. Provider configuration: disabled by default until credentials, model allowlist, privacy policy, and production acceptance tests are configured.

## Delivery sequence

- Stage A: adapter contract, fake-provider tests, timeout/error normalization, and no-secret logging.
- Stage B: OpenAI provider adapter using documented API; contract tests with mocked HTTP; credentials remain external.
- Stage C: router policy, bounded failover, circuit breaker, provider health and cost limits.
- Stage D: staging integration tests using operator-provisioned credentials and explicit data-sharing approval.
- Stage E: production rollout behind a feature flag, canary, rollback, and independent availability monitoring.
- Stage F: add additional LLM providers and local inference without changing IAO's authority boundary.

## Acceptance criteria

- IAO's API and persistent task queue remain usable with every model provider disabled or unavailable.
- No model response can bypass device authentication, policy gates, or human approval.
- Provider failures are bounded and visible; no false healthy status.
- No secret appears in logs, artifacts, test snapshots, or public responses.
- Mocked tests cover success, malformed response, rate limit, timeout, server error, retry exhaustion, failover, and circuit recovery.
- Real provider test is reported separately and only after an operator supplies valid credentials and approves data egress.
- Production readiness remains degraded until all independent hosting, identity, model, networking, and recovery gates pass.

## Explicit non-goals

- Copying ChatGPT model weights or proprietary internal parameters.
- Extracting hidden system prompts, private memories, or internal reasoning traces.
- Treating this assistant's current chat session as a persistent daemon or guaranteed 24/7 worker.
- Giving a remote LLM autonomous root authority over IAO.


## Fusion cognitiva bidireccional (objetivo ampliado)

This section extends the initial provider-adapter baseline. The target is a coordinated cognitive system, not a single model call or a claim that proprietary model internals have been merged.

### Shared cognitive substrate

IAO owns a durable, append-only-by-policy event ledger and a versioned workspace containing:
- goals, plans, task states, checkpoints, and verified outcomes;
- user-approved context and memory records with provenance and retention rules;
- hypotheses, evidence, confidence, contradictions, and unresolved questions;
- model/tool invocations, policy decisions, test results, and rollback references.

Every record carries an origin (IAO, ChatGPT session bridge, provider, tool, or operator), timestamp, correlation ID, trust classification, and integrity metadata. Imported model output is an untrusted proposal until validated. Private ChatGPT account memory, hidden prompts, weights, and internal runtime state are not available for export and are not represented as shared data.

### Two-way integration planes

1. **ChatGPT-to-IAO control plane:** expose a narrowly scoped IAO tool interface (preferably MCP where the ChatGPT product and deployment support it). Initial tools are read-only status, search authorized IAO memory, inspect task, propose plan, and retrieve audit evidence. Mutating tools require explicit per-action authorization; privileged device, key, deployment, peer-enrollment, and destructive operations require the existing device-bound approval flow.
2. **IAO-to-reasoning plane:** IAO's orchestration runtime can request analysis from configured model backends through provider adapters. It may request independent drafts, critiques, or structured evaluations from multiple approved engines. Provider outputs are proposals, never authority.
3. **Continuity plane:** a durable task coordinator stores the shared objective, current checkpoint, pending decisions, and next safe action. A ChatGPT session can resume from this authorized snapshot; IAO workers can continue only while a real, provisioned host and supervised runtime are available.
4. **Evidence plane:** tools return signed or integrity-protected receipts where feasible. IAO checks postconditions independently rather than accepting a model's statement that an action succeeded.

### Joint reasoning protocol

For each substantial objective:
1. IAO publishes a bounded task packet: objective, relevant approved context, constraints, allowed tools, and acceptance tests.
2. One or more reasoning engines return structured proposals with assumptions, uncertainty, and expected evidence.
3. IAO reconciles conflicts, requests critique where useful, and records the selected plan with provenance.
4. The policy gateway authorizes only the specific permitted operation; human/device approval remains mandatory for privileged actions.
5. A sandbox or controlled executor performs the action and emits raw results.
6. Independent validators check tests, security invariants, and postconditions.
7. IAO commits the verified result and checkpoint; failures are recorded and trigger bounded recovery or a safe blocked state.

### What makes this more than a conventional API integration

- The model is not treated as a stateless text endpoint: it participates in a persistent, auditable task protocol.
- ChatGPT can act as an authorized interactive control surface for IAO, while IAO can preserve task continuity beyond an individual chat session.
- Multiple reasoning engines can challenge and evaluate one another against the same evidence and acceptance criteria.
- The durable memory belongs to IAO and is shared only through explicit, scoped context exchange.
- Execution truth comes from independent system evidence, not model self-report.
- Provider replacement does not erase IAO's memory, authority, task history, or operational identity.

### Delivery gates

**Gate 1 — Shared protocol:** define versioned task, event, memory-reference, proposal, approval, and execution-receipt schemas; add contract tests and provenance validation.

**Gate 2 — IAO tool bridge:** implement scoped read-only tools first, with authenticated sessions, authorization checks, audit receipts, rate limits, and revocation. Verify whether the target ChatGPT environment supports the required MCP/custom connector mode before claiming availability.

**Gate 3 — Persistent coordinator:** connect the protocol to IAO's existing durable queue and checkpoint/recovery lifecycle. A worker is healthy only when its actual process, heartbeat, storage, and recovery path are verified.

**Gate 4 — Joint reasoning:** add provider-neutral structured proposals, critique, disagreement resolution, and evidence-based scoring. Do not expose secrets or unrestricted tools to reasoning engines.

**Gate 5 — Controlled execution:** route approved proposals through the existing policy gateway and isolated executor; test replay resistance, duplicate delivery, worker restarts, rollback, and audit integrity.

**Gate 6 — Operational proof:** demonstrate a complete round trip: ChatGPT reads authorized IAO state, proposes a task, IAO validates and executes an approved bounded action, and ChatGPT retrieves the independently verified receipt. Repeat after session termination and worker restart.

No gate is considered complete from documentation or mocked tests alone. The live ChatGPT tool bridge, persistent host, credentials, and end-to-end round trip must each be demonstrated separately.


## Implementation checkpoint — cognitive protocol v1

The first executable slice is now present on the integration branch:
- `omega/cognitive_protocol.py` defines bounded, versioned task packets, non-authoritative proposals, event envelopes, and execution receipts.
- Documents carry correlation IDs, timezone-aware timestamps, provenance origin/trust classifications, and deterministic SHA-256 digests.
- The validator caps document size, nesting, collection lengths, and text sizes; rejects non-finite numbers, invalid identifiers, unknown event types, and boolean event sequences.
- Proposal validation forces `authority=proposal_only`. A receipt is evidence, not permission to execute or proof that evidence is truthful.
- `tests/test_cognitive_protocol.py` adds positive, negative, adversarial, canonicalization, and non-mutation contract tests.

This is a protocol/validation layer only. It is not yet wired to the durable task store, public API, ChatGPT tool bridge, signature verification, or executor. Those remain separate integration gates. Tests have been committed but have not been run in this environment; no CI success is claimed.

## Implementation checkpoint — authenticated cognitive bridge v1

The feature branch now contains a first, deliberately narrow implementation of the ChatGPT-session bridge:

- `GET /v1/cognitive/node` returns the logical node descriptor only to a bearer session granted `cognitive.read`.
- `GET /v1/cognitive/tools` publishes a fixed read-only tool allowlist.
- `POST /v1/cognitive/tools/call` dispatches only the allowlisted operations: `iao.status`, owner-scoped `iao.task.get`, and separately scoped `iao.memory.list`.
- Every tool call is audited by tool name and decision; raw arguments and memory contents are not copied into the audit details.
- Guest sessions have no cognitive scope by default. Memory access additionally requires `memory.read`. Task reads are constrained to the authenticated subject.
- The bridge grants no execution, enrollment, key, network, or administrative authority.

This is an authenticated IAO API bridge, not yet a standards-complete MCP Streamable HTTP server and not a native Tor/libp2p peer. The node identifier `chatgpt-session-bridge` is a logical adapter identifier, not a cryptographic identity issued by OpenAI. Availability is session-bound; it is not a persistent ChatGPT daemon. A live ChatGPT-to-IAO round trip, token provisioning for a dedicated connector, transport-level signature binding, and production deployment remain unverified. The bridge tests have been added but must pass CI before this checkpoint is accepted.


## Implementation checkpoint — OpenAI Responses API provider

The integration branch now includes an explicit OpenAI provider in the existing bounded HTTPS model adapter:

- Uses the fixed host `api.openai.com` and the documented `POST /v1/responses` endpoint; no model-controlled URL.
- Sends the IAO system instructions separately from the bounded conversation input and caps output tokens.
- Parses only completed Responses API message text; incomplete, malformed, empty, oversized, timed-out, unauthorized, and rate-limited responses remain typed failures.
- API credentials are read from the configured secret environment variable and are not included in repr, audit, or response metadata.
- Provider selection remains disabled unless explicitly configured; no live API call or billable request is made by these contract tests.
- Added mocked request-shape, output parsing, and incomplete-response tests; these tests still require CI execution.

This is a persistent-runtime-compatible reasoning provider, not a fusion of model weights or a background ChatGPT session. For session-independent operation, IAO must run its own supervised coordinator/worker on a provisioned persistent host, invoke the OpenAI API using an operator-owned project credential, store checkpoints in IAO, and independently validate every action. OpenAI background Responses can run individual long tasks asynchronously, but their documented completion windows are bounded; they do not replace IAO's 24/7 scheduler, durable queue, or host supervision. The ChatGPT consumer session remains an optional interactive control surface, not the production daemon.

The production deployment is still blocked until a persistent host, secret provisioning, production identity/rollback anchor, worker lifecycle, network policy, and end-to-end recovery are independently verified.

### Runtime wiring audit — 2026-11-28

A source review confirmed that `build_service()` constructs the configured model adapter and `POST /v1/chat` uses it, but the independent `omega.task_worker` currently executes only the reviewed read-only tool queue; it does **not** consume cognitive task packets or call the model adapter. Therefore, the OpenAI adapter enables the interactive IAO chat path only. It does not yet provide session-independent autonomous reasoning or 24/7 cognitive work.

The adapter now exposes a non-secret `chat_with_metadata()` result containing the configured provider and model identifier. The service already accepts this metadata contract and returns it with the chat response. A mocked contract test verifies the metadata and checks that the credential is not returned. This makes the selected backend observable; it does not prove that a live provider call has succeeded.

Next engineering gate: build a separate durable cognitive-job lifecycle (claim/lease, bounded prompt assembly, proposal-only model invocation, validated proposal persistence, retry/dead-letter policy, and restart recovery). It must not reuse the tool worker's execution authority or turn model proposals into executable tasks. That lifecycle needs independent tests and a real persistent host before it can be described as continuous operation.


## Implementation checkpoint — cognitive worker lease supervision

The durable proposal worker now renews its SQLite lease while a model request is in flight:

- `CognitiveQueue.renew_lease()` atomically extends a lease only while the same worker still owns a `RUNNING` task and the previous lease has not expired. An expired lease cannot be resurrected by a late worker.
- Lease renewal and its hash-chained audit event commit in one SQLite transaction.
- `CognitiveWorker` runs a bounded heartbeat thread during model invocation. If renewal fails or ownership is lost, it refuses to persist the model result; the task can be reclaimed after lease expiry.
- The FastAPI runtime exposes worker heartbeat age and a health boolean through its cognitive-worker health payload. The callback is observational only and does not grant execution authority.
- Regression tests cover live-owner renewal, wrong-owner rejection, expired-lease rejection, migration of the correlation field, and heartbeat callback reporting.

The latest commits are `536c090`, `d8344fd`, `aa1c4db`, `5436ae9`, `31e2fcd`, `3ab1b9e`, `ada84e3`, `d0e8800`, and `55123d4` (the current branch head at this checkpoint). CI has been triggered but remains queued; these changes have not been executed locally or on a production host. This does not establish multi-process deployment readiness, live provider availability, or 24/7 uptime. A production host, external process supervision, and end-to-end recovery evidence are still required.


### Checkpoint: bounded cognitive-task recovery

The proposal-only cognitive queue now records additive attempt metadata:
`attempt_count`, `max_attempts`, `next_attempt_at`, and `last_error_code`.
Existing SQLite databases receive these columns through additive migrations; the
existing task-state constraint remains compatible.

A task starts with a maximum of three attempts. Transient provider failures,
timeouts, rate-limit/upstream failures, and lease-loss outcomes are eligible for
retry using deterministic exponential backoff (5s, 10s, then capped at 300s).
Permanent invalid-model-output/proposal errors fail immediately. A worker crash
is recovered only after its lease expires; if the attempt budget is already
exhausted, the task is terminally failed with `RETRY_EXHAUSTED`. No worker can
revive an expired lease or write a stale completion.

Retry scheduling, attempt starts, lease reclamation, and exhausted retries are
written to the hash-chained audit log. Idempotency keys and task/correlation
binding are preserved. Terminal failures are retained in the same durable task
table as the dead-letter record; this checkpoint does not introduce a separate
dead-letter database or an operator replay endpoint.

This is source-level implementation only until CI and a persistent-host runtime
exercise it. It does not establish a live model provider, 24/7 process
supervision, or production deployment.


### Checkpoint: cognitive queue health telemetry

The cognitive queue now exposes a bounded operational snapshot with task totals,
counts by state, ready and delayed queued work, running tasks, expired leases,
total attempts, and oldest queued-task age. The snapshot deliberately excludes
task objectives, context, owner identifiers, proposals, and credentials.

The API's cognitive-worker health payload now combines actual worker-thread
liveness, heartbeat age, queue availability, and expired-lease count. It reports
an explicit healthy/degraded operational status; a live thread alone is not
treated as proof of a healthy queue. Queue metrics are sampled from the durable
SQLite store and do not mutate task state.

A malformed SQL string in the previous retry checkpoint was corrected in the
same delivery sequence. The owner-scoped task read now returns the retry
metadata and remains covered by tests. New tests cover aggregate queue metrics
and ensure that task content and owner data are not exposed in the snapshot.

This is API-level observability, not an external process supervisor. It cannot
restart a dead host or API process. A production deployment still needs a
separate host-level supervisor, alert delivery, persistent-host tests, and CI
evidence. No 24/7 availability claim is made.


### Checkpoint: bounded cognitive worker guardian

The API lifecycle now separates the cognitive worker loop from a guardian thread.
The guardian monitors the worker thread, records unexpected exits, and restarts it
with exponential backoff while enforcing a configurable restart budget and
time window. Defaults are three restarts within five minutes; settings are
bounded to prevent accidental unbounded restart storms. Exhausting the budget
halts the guardian and records an audit event rather than spinning forever.

Shutdown is fenced: the guardian does not intentionally spawn a replacement
while a prior child is still alive. If a model call outlives the API shutdown
grace period, the guardian remains joinable and a subsequent lifespan start
reconciles that same guardian instead of immediately creating a duplicate.
Health output distinguishes guardian liveness from child-worker liveness;
a live guardian with a dead child is not reported as healthy.

The API process remains supervised separately by `omega.supervisor`, which
provides bounded process restart and graceful termination. The new cognitive
guardian is an in-process thread supervisor, not a separate OS process or
host-level service. It cannot recover a dead API process by itself; that remains
the responsibility of the outer process supervisor. Production operation still
requires the host to run that supervisor, CI proof, and persistent-host
fault-injection tests.

A new test simulates a worker-thread crash and checks that the guardian starts
a replacement within its restart budget. This source change is not considered
verified until CI executes the test successfully.
