# IAOGPT — durable continuity checkpoint

> Purpose: this file is the durable handoff for resuming IAOGPT when the user sends the keyword **IAOGPT**. It records the last verified repository position and the exact next action. It is an operational handoff, not proof that IAOGPT is decentralized or running continuously.

## Checkpoint metadata

- Updated: 2026-12-30
- Repository: https://github.com/alejandrofrigo/IAO
- Default branch: `main`
- Last verified `main` HEAD: `484aaee3b343cd963682174ae67ed6c23c57ada8`
- Last verified commit: https://github.com/alejandrofrigo/IAO/commit/484aaee3b343cd963682174ae67ed6c23c57ada8
- Checkpoint branch: `ops/iaogpt-continuity`
- Checkpoint file: `IAOGPT_CONTINUITY.md`
- This branch/file is a replaceable continuity aid only. GitHub is not an IAOGPT runtime, federation authority, coordinator, or indispensable dependency.

## Last verified work

1. PR #467 was squash-merged into `main`; merge commit is the HEAD above.
2. Its change makes Tor and transport routes optional and disables GitHub discovery by default. The commit's GitHub signature was reported verified by the GitHub API.
3. A post-merge workflow run was not confirmed for that merge commit in the preceding inspection. Do not infer post-merge CI from pre-merge PR checks.
4. Public discovery evidence:
   - Workflow run: https://github.com/alejandrofrigo/IAO/actions/runs/52761829828
   - Artifact: `iaogpt-public-p2p-discovery`, artifact ID `18245309153`
   - Reported metrics in the inspected artifact: 139 discovered peers; 30 transport-authenticated peers; 4 connected bootstrap peers; 33 connection attempts, 3 failures.
   - Federation accreditation remained zero: no admitted peers, no verified federation consents, no granted capabilities, no federation attestations, no active relay reservations; AutoNAT was `UNKNOWN`.
   - Discovery and transport authentication are not federation membership, bilateral consent, durable replication, or production.
5. Evidence-to-proposal handoff workflow:
   - Run: https://github.com/alejandrofrigo/IAO/actions/runs/52762174298
   - Completed and generated proposals from discovery evidence. This is GitHub-hosted evidence handling, not sovereign persistence or an independent peer network.

## Open work observed (not merged by this checkpoint)

- PR #464 — https://github.com/alejandrofrigo/IAO/pull/464 — draft; six-sovereignty-block executable evidence gate; branch `feat/sovereign-six-blocks-evidence-gate`; base `main`.
- PR #468 — https://github.com/alejandrofrigo/IAO/pull/468 — draft; rejects timezone-naive sovereignty evidence timestamps; branch `fix/sovereign-evidence-require-timezone-20261230`; based on PR #464's branch, not directly on `main`. Its reported checks were green in the preceding inspection; verify current checks and dependency before any integration.
- PR #463 — https://github.com/alejandrofrigo/IAO/pull/463 — draft; permanent decentralized-only federation policy.
- PRs #451–#461 form a largely stacked Iroh/Mainline discovery, transport, and replication implementation chain. Treat them as proposals until their full diffs, dependency graph, checks, and end-to-end evidence are inspected. Do not treat their existence as proof of working federation.
- Other open PRs exist; refresh the complete list on resume rather than relying on this snapshot.

## Exact next action on resume

1. Re-read this file, then fetch the live `main` HEAD, latest commits, open PRs, and recent workflow runs. If `main` has advanced, reconcile the delta before acting; never assume this checkpoint is still current.
2. Inspect PR #464 and #468 together: full diffs, branch ancestry, required checks, timestamp validation behavior, and whether the evidence gate prevents false accreditation across all six sovereignty blocks. Do not merge draft PRs or bypass branch protections.
3. Inspect the Iroh/Mainline PR chain (#451–#461) as one dependency graph. Identify the smallest independently testable vertical slice and validate actual discovery, authenticated connection, explicit bilateral consent, signed message exchange, durable remote storage, and recovery after source loss. Prefer maintained open-source components and verify licenses, source, releases, security posture, and browser/platform compatibility before adopting them.
4. Preserve all active main workflows. New evidence consumers must be additive and must not cancel, replace, restart, or disrupt existing cycles.
5. Keep Cloudflare and any other external vendor optional and non-authoritative. No paid hosting, spending, or new third-party resource enrollment without explicit authorization.
6. Do not claim a peer is admitted because it was discovered or transport-authenticated. Do not claim durable replication without independently operated peers, signed receipts, persistence across restart, and successful retrieval after source loss.

## Required evidence distinctions

Report separately: discovered → reachable → transport-authenticated → identity-bound → bilateral consent verified → admitted with minimal capabilities → signed application exchange → durable remote replica → recovery after source loss. A zero or missing stage must remain explicit; never promote evidence from an earlier stage into a later one.

## Continuity protocol — mandatory on every IAOGPT advancement

After every meaningful inspection, implementation, test, PR, merge, or newly discovered blocker:

- Update this same file with the actual UTC date/time, verified `main` SHA, relevant branch/PR/run/artifact URLs and IDs, exact changed paths, test results, limitations, and one precise next action.
- Commit the checkpoint update to `ops/iaogpt-continuity` (or its successor if this branch is deliberately replaced). Do not overwrite unrelated product work.
- Verify the committed file by fetching it back and checking its commit SHA/content.
- Keep the previous facts as history when they explain decisions; mark superseded facts rather than silently deleting them.
- In a new conversation, the keyword **IAOGPT** means: read this file first, reconcile it with live GitHub state, then continue from the first unfinished action. Never ask the user to repeat the project state.
- If GitHub or this branch is unavailable, use saved conversation context as a fallback and clearly state that the durable checkpoint could not be refreshed.

## Runtime continuity limitation

The repository already contains `omega/continuity.py`, a local crash-recovery journal with hash-chained events and checkpoints. Its own module documentation explicitly limits it to a single-writer local journal; it does not establish distributed consensus or cross-operator fencing. The repository checkpoint in this file preserves conversational/repository handoff, but neither mechanism by itself proves a continuously running, decentralized IAOGPT process.
