# IAO Agent Operating System (ECC-inspired)

Status: **agent runtime integrated into signed queued chat; autonomous tool orchestration and persistent host operation remain incomplete**.

This adapts useful ECC patterns without importing ECC wholesale or coupling IAO to one coding-agent vendor. Upstream: https://github.com/affaan-m/ECC (MIT). IAO owns the implementation; it is not an ECC-compatible runtime.

## Runtime integration

The production chat execution path is the existing IAO pipeline:

1. Operator sends `POST /v1/chat` with `execution_mode="queued"`, selected `agent_profile`, and optional `skills`.
2. The exact request body digest, including agent/skill selection, is verified through the existing one-time ECDSA P-256 primary-device proof and authenticated operator-session/device binding.
3. The service persists the selected agent and skill IDs in the durable IAO task intent. Idempotency is bound to the exact request digest.
4. The existing `omega.task_worker.TaskWorker` claims the task with its lease/heartbeat and revalidates the operator identity/device binding before calling the configured model adapter.
5. `iao_agents.runtime.AgentRuntime` loads only exact allowlisted Markdown role and skill contracts, applies bounded context sizes, and prepends the specialist system instruction to the model messages.
6. The model adapter calls the configured provider and records model identity metadata. The reply remains `NON_AUTHORITATIVE_MODEL_OUTPUT`; it cannot authorize tools, execute code, or change production state.

This means agent selection is now part of the actual queued-chat runtime, not merely a declarative catalog. Existing synchronous guest chat remains unchanged. The production task worker—not the separate build-supervisor demo queue—owns the signed queued chat lifecycle.

## Agent catalog

Twelve specialist roles are available to queued chat:
- orchestrator
- architect
- builder
- test_engineer
- reviewer
- security_auditor
- recovery_operator
- researcher
- memory_curator
- operations_engineer
- federation_engineer
- provider_router

These are role contracts loaded into model context. They are not twelve independent daemon processes, and they do not have direct shell, GitHub, deployment, or remote-node privileges.

## Skills-first library

Allowlisted, versioned skills:
- `iao-plan-test-implement-review`
- `iao-security-gate`
- `iao-recovery-checkpoint`
- `continuous-learning-v2`
- `agent-evaluation`
- `parallel-worktrees`
- `context-budget`
- `research-first`

The API accepts at most five unique skill IDs. Unknown IDs, unsafe paths, symlinked resources, invalid message roles, and oversized instructions fail closed. Skills are Markdown procedures, not executable hooks.

## Memory and learning

- Existing user memory endpoints remain consent-gated and subject-scoped.
- The append-only `LearningJournal` stores only allowlisted outcome metadata with restrictive permissions.
- The continuous-learning skill defines candidate extraction, confidence, provenance, promotion, and expiry.
- Automatic extraction/retrieval/promotion of learned instincts is **not yet wired**. No model prompt or raw conversation is automatically persisted as a learned fact.

## Hooks, security and evaluation

- The runtime uses deterministic API and worker boundaries rather than executing arbitrary upstream ECC hooks.
- Primary-device authorization is inherited from `DeviceAuthority.verify_request` plus operator-session/device binding; agent/skill selection is covered by the signed request body.
- The independent TaskWorker still enforces lease ownership, task expiry, policy version, read-only tool allowlists, and worker-side authorization revalidation.
- Agent evaluation and parallel-worktree skills are present as reviewed procedures; an automated eval harness and worktree manager are follow-up components.
- No AgentShield binary or external security scanner is installed or claimed.

## Boundaries still open

- The separate `iao_agents.AgentKernel` is a policy/routing prototype with an injected verifier; it is not the production authorization path. Production queued chat uses the existing ECDSA-backed service pipeline described above.
- Multi-agent delegation (planner → specialist → reviewer), separate model/provider routing per role, and model-call/token budget enforcement inside a multi-step agent graph are not yet implemented.
- Agent roles cannot write files, run tests, create commits, open PRs, merge, or deploy through this chat runtime. Those actions remain separate, explicitly authorized engineering operations.
- The existing five-motor supervisor, federation and P2P components are not automatically controlled by these agent prompts.
- No automatic merge, deployment, paid infrastructure, third-party host provisioning, or external-node enrollment.
- GitHub Actions is bounded validation/dispatch only, not a 24/7 daemon.
- Persistent runtime remains **BLOCKED_HOST_REQUIRED** until an operator-authorized dedicated host is connected and restart/availability tests pass.

## Acceptance evidence

- A queued chat request's exact body digest includes agent and skill selection and is checked by the primary-device ECDSA verifier.
- Only allowlisted agent and skill identifiers are accepted.
- The task worker revalidates operator session/device binding before model invocation.
- Model output remains non-authoritative.
- Unknown roles, skills, unsafe files, and invalid context are rejected.
- Persistent availability and restart recovery must be demonstrated on the target dedicated host before production completion.
