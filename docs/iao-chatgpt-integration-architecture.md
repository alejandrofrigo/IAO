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
