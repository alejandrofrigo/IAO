# IAO Agent Operating System (ECC-inspired)

Status: **implemented foundation; integration and persistent operation incomplete**.

This adapts useful ECC patterns—specialist agents, reusable skills, event/policy gates, compact persistent learning, independent review, test-first engineering, and security scanning—without importing ECC wholesale or coupling IAO to one coding-agent vendor. ECC is MIT-licensed; upstream: https://github.com/affaan-m/ECC. This is an IAO-owned implementation, not a claim of ECC runtime compatibility.

## Components
- **Agent profiles** (agents/): declarative role boundaries for architect, builder, reviewer, and security auditor. Instructions, not autonomous processes.
- **Kernel** (iao_agents/kernel.py): uniquely routes registered task kinds; requires injected primary-device signature verification; requires separate approval verification for privileged work; submits accepted tasks to the durable SQLite queue.
- **Skills** (skills/): reusable plan/test/review, security, and recovery procedures. Version-controlled Markdown; not executable by themselves.
- **Hooks / gates**: deterministic pre-enqueue signature, route, and approval checks. No arbitrary shell hooks or model-generated callbacks are loaded.
- **Learning journal**: append-only, mode-0600 JSONL with allowlisted outcome metadata only. Excludes prompts, payloads, signatures, secrets, and transcripts.
- **Supervisor**: existing iao_build queue/worker lifecycle remains the execution substrate.

## Task lifecycle
primary-device signed directive → canonicalization → unique agent route → privileged approval gate (if needed) → durable deduplicated queue → fixed allowlisted handler → checkpoint/heartbeat → tests/review → sanitized learning event.

The kernel is an integration boundary. The production ECDSA verifier must be wired by the service layer to omega.device_authority after a protocol-specific integration test proves canonical bytes and replay protections. No default verifier exists. The iao_build HMAC helper remains test-only and is not accepted as production authority here.

## ECC patterns and IAO status
| ECC pattern | IAO implementation | State |
|---|---|---|
| Specialist agents | Declarative profiles | Foundation added |
| Skills-first workflows | Versioned Markdown skills | Foundation added |
| Hooks and guardrails | Deterministic kernel gates | Foundation added |
| Persistent memory / instincts | Sanitized append-only learning journal | Metadata only; retrieval/evolution deferred |
| TDD and verification loops | Engineering skill and CI tests | Workflow defined; evidence per change |
| Independent fresh-context review | Reviewer role | Process defined; automated reviewer not wired |
| AgentShield-style audit | Security-auditor role and security gate | No external scanner installed or claimed |
| Cross-harness adapters | Provider-neutral role/task contracts | Deferred |
| Control pane / observability | Existing supervisor metrics | Dashboard and agent-level metrics deferred |

## Safety and non-goals
- No automatic merge to main, deployment, paid infrastructure, or third-party host provisioning.
- No unbounded agent loops, unreviewed self-modifying code, or execution of arbitrary model output.
- No secrets in Git, logs, skills, or memory.
- GitHub Actions is bounded validation/dispatch only, not a 24/7 daemon.
- Persistent runtime remains **BLOCKED_HOST_REQUIRED** until an operator-authorized dedicated host is connected and restart/availability tests pass.

## Acceptance tests
- Missing/invalid primary-device signature is rejected before enqueue.
- Signed run_tests routes uniquely to test_engineer and is deduplicated by durable queue.
- build_container is rejected without separate human approval proof.
- Learning records contain only allowlisted metadata.
- Supervisor recovery, lease, checkpoint, and shutdown tests pass on target host before persistent operation is claimed.
