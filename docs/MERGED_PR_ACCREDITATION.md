# IAOGPT merged pull-request accreditation

The recurring audit covers PR numbers 1 through 379, inclusive. It queries
GitHub for each number and includes only PRs with a non-null merged_at value.

## What the auditor proves

For every merged PR it records the PR URL, merge timestamp, base branch, head
SHA, merge commit SHA, changed filenames, GitHub Check Runs, and legacy
commit-status contexts for the exact PR head SHA.

Core CI classification is PASS, FAILED, PENDING, NO_CHECK_EVIDENCE, or
INCOMPLETE_OR_NON_SUCCESS. Repeated check runs are reconciled by check name:
a successful run satisfies that check even if a duplicate run was cancelled.
Skipped-only, neutral-only, cancelled-only, or unknown required checks are
INCOMPLETE_OR_NON_SUCCESS, never PASS. Duplicate runs are reconciled by check
name: a successful rerun satisfies the check even if an earlier duplicate was
cancelled. Cloudflare Workers, read-only self-review, persistent deployment,
OCI publishing, Pages publishing, and the explicitly guarded Android workflow
are retained as optional checks, not core CI gates; their skipped/failed states
remain visible and do not masquerade as functional test passes. Administrative
auto-merge actions are also optional. Third-party commit-status contexts (such
as Vercel) are reported separately and do not block core CI accreditation. The JSON report
includes raw check names, conclusions, optional checks, external status
contexts, URLs and a SHA-256 digest. The Markdown report provides a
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

The workflow runs on pushes to main, every six hours, on pull requests to main,
and manually through Actions > IAOGPT merged PR accreditation. Manual inputs
can narrow the range.

The workflow is read-only. It does not merge PRs, change repository settings,
create credentials, mutate peer membership, or cancel existing IAOGPT cycles.
