---
name: parallel-worktrees
description: Safely partition independent IAO engineering work across isolated branches and worktrees.
---
# Parallel Worktrees
1. Build a dependency graph before parallelizing; keep conflicting files in one workstream.
2. Give each worker a dedicated branch/worktree and explicit path ownership.
3. Share no writable working directory, credentials, or mutable runtime state between workers.
4. Cap concurrency and model-call budgets; cancel dependent work after a blocking failure.
5. Require tests and independent review before integration; resolve conflicts explicitly.
6. Never auto-merge to main or deploy from a worker branch.
