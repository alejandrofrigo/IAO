---
name: agent-evaluation
description: Evaluate IAO agent quality using deterministic task suites and evidence-backed graders.
---
# Agent Evaluation
- Maintain versioned test cases for task correctness, policy compliance, refusal boundaries, and recovery.
- Use deterministic assertions for schemas, permissions, idempotency, and state transitions.
- Score model outputs separately from tool execution; a fluent answer is not proof of correctness.
- Record pass rate, regression delta, latency, model identity, and failure category without raw secrets or user content.
- Require independent review for high-impact evaluation changes.
- Never promote an agent or skill solely on a single successful example.
