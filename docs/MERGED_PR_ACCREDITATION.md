# IAOGPT merged pull-request accreditation

The recurring audit covers PR numbers 200 through 379, inclusive. It queries
GitHub for each number and includes only PRs with a non-null merged_at value.

## What the auditor proves

For every merged PR it records the PR URL, merge timestamp, base branch, head
SHA, merge commit SHA, changed filenames, GitHub Check Runs, and legacy
commit-status contexts for the exact PR head SHA.

The CI classification is PASS, FAILED, PENDING, NO_CHECK_EVIDENCE, or
INCOMPLETE_OR_NON_SUCCESS. The read-only self-review workflow is recorded separately. For historical runs
before blocked decisions were made to fail the check, a green check may mean
only that evaluation completed; the retained artifact's decision is authoritative.
The current workflow exits nonzero unless the decision is APPROVED. It evaluates only evidence completed by the PR merge
time, uses the latest non-cancelled result per internal GitHub Actions check,
and records third-party GitHub Apps and Vercel/Cloudflare status contexts
separately so external deployment quotas do not masquerade as IAOGPT test
failures. The report also performs a retrospective path/workflow policy evaluation for every merged PR. It flags protected paths, unreviewed workflow files, deletions and renames, and statically checks allowlisted workflow files at the PR head SHA. This is not semantic code review or human approval. The historical self-review workflow signal is reported separately because a green workflow run can mean only that evaluation completed, not that its decision was APPROVED. The JSON report includes raw check names, conclusions, URLs and a SHA-256 digest. The Markdown report provides a
per-PR inventory. GitHub Actions uploads both as a retained artifact.

## What it does not claim

Merge provenance and green CI do not prove that a feature is correctly wired,
active in a persistent runtime, or working against independent peers. The
auditor deliberately reports live runtime accreditation as
NOT_ASSESSED_BY_MERGE_OR_CI. Those claims need capability-specific tests and
live evidence, including bilateral signed consent, application messages,
durable remote receipts and source-loss recovery where applicable.

A missing PR number is reported as NOT_FOUND. An existing but unmerged PR is
reported as NOT_MERGED. Neither is silently counted as accredited.

## Running

The workflow runs on pushes to main, every six hours, and manually through
Actions > IAOGPT merged PR accreditation. Manual inputs can narrow the range.

The workflow is read-only. It does not merge PRs, change repository settings,
create credentials, mutate peer membership, or cancel existing IAOGPT cycles.
