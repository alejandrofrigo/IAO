---
name: context-budget
description: Control IAO model context, retrieval, and inference cost without dropping required evidence.
---
# Context Budget
- Load role and skills on demand; do not include the entire agent catalog in every prompt.
- Retrieve only relevant source ranges and preserve exact citations/provenance.
- Summarize completed work into durable decisions, open risks, and next actions.
- Enforce per-task model-call, token, and wall-clock budgets before dispatch.
- Prefer configured low-cost models for classification and routine summaries; use stronger configured models only when policy and budget allow.
- Never truncate authorization, safety constraints, acceptance criteria, or critical source evidence to meet a budget.
