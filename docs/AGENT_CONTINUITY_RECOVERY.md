# IAO agent continuity and recovery

## Implemented in this change

- `omega.continuity.ContinuityJournal` stores a crash-safe JSON checkpoint and an append-only SHA-256 hash-chained event journal.
- Event IDs provide idempotent append semantics; reusing an ID with different content fails closed.
- Task submissions are idempotent. Claims carry monotonically increasing local fencing tokens; a worker with an obsolete token cannot complete a task.
- Startup recovery returns interrupted `RUNNING` tasks to `QUEUED`, increments their fencing token, and records the recovery.
- `omega.autonomous_core.AutonomousCore` now mirrors task submission, start, block, recovery and completion into the continuity journal and checkpoints task state after completion.
- Tests cover restart recovery, checkpoint integrity, event tampering, idempotency and stale-worker fencing.

## Operational boundaries

This is durable local recovery, not proof of a distributed lease or a globally coordinated multi-peer scheduler. The journal is single-writer within one state directory. A hash chain detects accidental or unauthorized modification relative to its retained history; it is not a digital signature and does not establish who authored an event.

Cross-peer failover still requires independently operated peers, authenticated transport, replicated checkpoint acknowledgements, consensus or an equivalent conflict-resolution protocol, and durable source-loss recovery evidence. A peer must not claim a task merely because it can read another peer's checkpoint.

This change does not keep a ChatGPT browser session alive, restart ChatGPT's hosted session, or grant IAO access to private ChatGPT internals. An authorized model adapter can resume a separate IAO agent from its own saved state when its provider is reachable and authorized. Provider availability, credentials, rate limits and platform policy remain external dependencies.

No current workflow or schedule is disabled, no external peer consent is fabricated, and no paid infrastructure is introduced.
