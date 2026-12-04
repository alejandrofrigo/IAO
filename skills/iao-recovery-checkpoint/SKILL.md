---
name: iao-recovery-checkpoint
description: Recover IAO build work safely after worker or host interruption.
---
# IAO Recovery and Checkpoint
1. Read durable queue state and identify expired leases; never assume a prior worker completed a task.
2. Reclaim only tasks whose lease expired and whose authorization remains valid.
3. Resume from the last validated checkpoint; re-run idempotent steps if checkpoint integrity is uncertain.
4. Preserve append-only audit history and emit sanitized recovery events.
5. Verify the resulting artifact and tests before marking the task complete.
6. On repeated failure, mark blocked and request operator review; do not loop indefinitely.
