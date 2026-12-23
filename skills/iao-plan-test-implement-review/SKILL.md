---
name: iao-plan-test-implement-review
description: Evidence-driven engineering workflow for every non-trivial IAO change.
---
# IAO Plan → Test → Implement → Review → Verify
1. Inspect current branch, working tree, relevant code, tests, and latest workflow evidence.
2. Write a bounded plan with acceptance criteria, risk, affected files, and rollback.
3. Add a failing regression test before implementation when feasible; record RED evidence.
4. Implement the smallest change satisfying acceptance criteria.
5. Run focused tests, the relevant full suite, compilation/static checks, and git diff --check.
6. Request independent review; resolve critical/high findings.
7. Commit on an isolated feature branch. Do not merge or deploy without explicit authorization.
8. Record commit, workflow URLs/status, test commands/results, limitations, and next action.

A queued workflow is not a pass. Green CI is not deployment. Deployment is not proof of persistent operation.
