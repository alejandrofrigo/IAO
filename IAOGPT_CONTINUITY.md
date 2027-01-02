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


## Resumption update — 2026-12-30T14:01:32.737Z

### Live repository reconciliation

- Live `main` remains `484aaee3b343cd963682174ae67ed6c23c57ada8`; latest ten-commit query confirms no newer commit. The last two main commits are `7baadd02f2758882e3d4faf324a2dc6f5b7b8f59` and `484aaee3b343cd963682174ae67ed6c23c57ada8`.
- Checkpoint branch commit `771010281cee139f489414dd27bc5fe6a6be2832` is present and its file was fetched back successfully (blob SHA `59cc403e6330e5085bb817030cc34a6569c2879c` before this update).
- Checkpoint-branch workflows after the file commit: quality gate run [52764664809](https://github.com/alejandrofrigo/IAO/actions/runs/52764664809) succeeded; mobile browser run [52764664826](https://github.com/alejandrofrigo/IAO/actions/runs/52764664826) succeeded; container qualification [52764664892](https://github.com/alejandrofrigo/IAO/actions/runs/52764664892) was in progress at inspection; IAO CI [52764664882](https://github.com/alejandrofrigo/IAO/actions/runs/52764664882) was pending. These are branch validation runs, not production or mainline deployment evidence.
- Several superseded runs on the checkpoint branch's initial commit were cancelled when the checkpoint file was committed. Their `head_branch` was `ops/iaogpt-continuity`, not `main`; no evidence indicates the main-branch cycles were cancelled by this checkpoint update.

### Evidence gate review: PR #464 and #468

- PR #464 remains draft: https://github.com/alejandrofrigo/IAO/pull/464. It adds `omega/sovereign_six_blocks.py`, tests, and the six-block contract.
- The gate checks six blocks and requires each criterion to carry `verified=true`, a nonempty URI, a 64-character SHA-256, timestamp and verifier string. Its own documentation explicitly says it only validates envelope structure; it does not fetch artifacts, validate signatures or independently attest evidence. Therefore it is not yet a cryptographic evidence verifier or production accreditation mechanism.
- PR #464's original timestamp parser accepts timezone-naive timestamps. PR #468 correctly rejects timestamps without an explicit UTC offset/`Z` and adds a regression test. PR #468 remains draft and is stacked on #464: https://github.com/alejandrofrigo/IAO/pull/468. Its 13 reported checks all completed successfully, including Python 3.12/3.13, mobile Chromium, Docker, API contracts and validation.
- PR #464 has a mixture of successful and cancelled checks across attempts; Python 3.12/3.13 succeeded on its latest listed attempt, while several jobs were cancelled. Do not call its full required validation complete based on the combined historical check list.
- PR #464 is based on `377c03f...`; current main is two commits ahead of that base (`7baadd0...` then `484aaee...`). Rebase/update ancestry and rerun checks before any integration. Both PRs remain draft; neither was merged.

### Iroh/Mainline chain inspection: PRs #451–#461

- #451 adds the Iroh Python FFI transport with authenticated QUIC, signed IAOGPT hello, and optional relay URLs; its description explicitly says this is not Iroh Docs/Blobs/Gossip replication.
- #453 adds an isolated Rust Mainline discovery sidecar; its resolver returns candidates only and explicitly grants no membership/capabilities.
- #454 adds Iroh Docs/Blobs/Gossip and persistent local state. Its IPC only imports read-only sharing tickets; write-ticket sharing is intentionally withheld pending IAOGPT identity and bilateral BASIC authorization.
- #455 tests two Iroh endpoints in one process, loopback-only, with restart persistence. The PR explicitly says this is not independent-machine, public Internet, NAT traversal or federation-admission evidence.
- #456 adds a self-operated Mainline address-index service, but the implementation is not deployed; its index is documented as in-memory/ephemeral. At least one independently operated, externally reachable service and DHT bootstrap are still needed for the current resolver path.
- #457 adds signed BEP 44 endpoint address records; #458 tests them on a local Mainline testnet and rejects signer mismatch. These do not prove public reachability.
- #459 adds signed transport-ID-to-canonical-identity bindings and persistence in the peer ledger; this branch is separate from the #457/#458/#460 chain and must be integrated deliberately.
- #460 only advertises explicitly operator-configured external addresses; it does not perform automatic public-IP discovery, NAT traversal or port forwarding. Its Mobile Chromium check failed twice. One inspected job log identifies `tests/browser/test_operator_identity_mobile.py::test_mobile_chromium_bootstrap_login_and_read_only_device_binding` failing at line 210: after root bootstrap and operator login, the “Vincular dispositivo primario” button remains disabled. Do not bypass the UI gate; trace the authority returned by `/v1/operator/session/status` and reconcile the test's expected state with the authorization state machine.
- #461 adds Linux x86_64, Linux ARM64, macOS ARM64 and Windows x86_64 build matrix. Linux x86_64, Linux ARM64 and Windows x86_64 checks passed; macOS ARM64 was cancelled, so the full matrix is not yet proven.
- The chain remains a set of draft, stacked proposals, not an integrated public federation. Mainline address-index deployment, independent operator participation, public reachability, bilateral BASIC admission, signed application exchange, and source-loss recovery remain unproven.

### Next exact action

Trace the #460 mobile identity-state failure end to end: inspect the API implementation of `/v1/operator/session/status`, the root/device bootstrap and login state transitions, and the browser gate logic. Determine whether the test is stale or the authorization-state mapping is wrong; fix only the actual cause on an isolated branch, preserve all existing workflows, and require the mobile test plus the full relevant quality checks to pass. Then update this checkpoint with exact commit/run evidence. Do not enable device binding merely to satisfy a test.


## Implementation update — 2026-12-30T14:06:12.371Z

### Browser federation regression traced and isolated

- Re-ran the failed mobile integration job from PR #460's workflow run [52602331760](https://github.com/alejandrofrigo/IAO/actions/runs/52602331760), job [163317348443](https://github.com/alejandrofrigo/IAO/actions/runs/52602331760/job/163317348443). The rerun failed in `test_mobile_new_chat_signs_limited_basic_consent_and_starts_onboarding`: the Ed25519 identity and signed BASIC consent existed, but the persisted `invitation-state` record was absent. This is a distinct failure from the earlier run's operator-identity test failure at line 210.
- PR #465 contains a recovery fix that reconstructs/persists `invitation-state` from an already-valid signed consent. However, #465's mobile test passed while its real cross-runner relay tests and verifier failed.
- PR #465 run [52657449619](https://github.com/alejandrofrigo/IAO/actions/runs/52657449619): Chromium A/B, mobile browser, local model inference and relay-candidate probe passed; both independent-peer jobs failed, and verifier reported `EXPECTED_TWO_CROSS_RUNNER_PEERS:0`. The peer logs show relay reservations and signed relay-address exchange succeeded, but control-protocol dialing then reported `LIBP2P_RELAY_DIAL_FAILED: The stream has been reset`, with STUN binding timeouts also observed. This does not prove successful cross-runner federation.
- Inspected `web/hostless-federation.js` at PR #465 head. Both `node.handle` callbacks used `async (stream, connection) =>`, but the official js-libp2p `Libp2p.handle` API passes a single object containing `stream`, `connection` and `protocol`. The repository's pinned browser runtime is `libp2p@3.6.2`. References: https://libp2p.github.io/js-libp2p/interfaces/_libp2p_interface.Libp2p.html and https://libp2p.github.io/js-libp2p/interfaces/_libp2p_interface.StreamHandlerOptions.html.
- This API mismatch is consistent with the observed handler failure: the positional `connection` argument is undefined, so the inbound handler can throw while reading `connection.remotePeer`, resetting the stream. Treat this as a strongly supported root-cause hypothesis pending the new E2E result, not as a confirmed fix yet.

### New isolated correction PR

- Created draft PR #469: https://github.com/alejandrofrigo/IAO/pull/469
- Base: PR #465 branch `fix/browser-libp2p-encrypters-and-consent-recovery`, head commit `ceed6f65b1164960fecd7ce7d928a289d8678b8e`.
- Changed exactly:
  - `web/hostless-federation.js`: both control and binary handlers now use `async ({ stream, connection }) =>`.
  - `tests/test_browser_libp2p_webtransport_contract.py`: contract now requires exactly two object-destructuring handlers and rejects the obsolete positional callback.
- The new branch files were fetched back and checked: two updated runtime handlers, zero obsolete runtime handlers; contract assertion present.
- Validation started on the exact PR #469 head:
  - Browser federation A/B E2E run [52766118521](https://github.com/alejandrofrigo/IAO/actions/runs/52766118521): relay-candidate probe, local inference and Chromium A/B were running at checkpoint time.
  - Mobile browser run [52766118739](https://github.com/alejandrofrigo/IAO/actions/runs/52766118739): running.
  - Quality gate [52766118619](https://github.com/alejandrofrigo/IAO/actions/runs/52766118619): queued.
  - Container qualification [52766118971](https://github.com/alejandrofrigo/IAO/actions/runs/52766118971): running.
  - Python CI [52766118610](https://github.com/alejandrofrigo/IAO/actions/runs/52766118610): running.
- PR #469 remains draft. Do not merge it or #465 until the cross-runner A/B test and verifier produce two independently authenticated peer records, the mobile suite passes, and all required checks pass.

### Next exact action

Refresh PR #469's checks and run [52766118521](https://github.com/alejandrofrigo/IAO/actions/runs/52766118521). If the A/B relay authentication and artifact verifier pass, inspect their artifacts for distinct PeerIDs, bilateral signed BASIC consent, and signed application exchange before updating any accreditation. If they fail, read both peer logs and verifier diagnostics, isolate the next protocol defect, and keep both PRs draft. Do not claim admission, durable replication or production from this relay-handshake fix alone.


## PR #469 validation refresh — 2026-12-30T14:08:16.810Z

- Exact tested head remains `ceed6f65b1164960fecd7ce7d928a289d8678b8e`.
- Passed:
  - Mobile Chromium identity integration: [run 52766118739](https://github.com/alejandrofrigo/IAO/actions/runs/52766118739).
  - IAO quality gate validation: [run 52766118619](https://github.com/alejandrofrigo/IAO/actions/runs/52766118619).
  - Browser local A/B test, relay-candidate probe and real local model inference are completed successfully within [browser federation run 52766118521](https://github.com/alejandrofrigo/IAO/actions/runs/52766118521).
- Still running at this refresh:
  - Independent cross-runner peer A (job `163319572357`) is executing the two-independent-browser-peers relay test.
  - Independent cross-runner peer B (job `163319572430`) has completed checkout, dependency install and browser bundle build; Chromium installation is running.
  - Python 3.12/3.13 complete test suites: [run 52766118610](https://github.com/alejandrofrigo/IAO/actions/runs/52766118610).
  - Container build and API/worker identity tests: [run 52766118971](https://github.com/alejandrofrigo/IAO/actions/runs/52766118971).
- The independent-peer verifier has not run yet; it is gated on both peer jobs. No cross-runner success can be claimed at this time.
- Next: refresh these same runs; inspect both peer logs and verifier artifact once produced. Keep PR #469 draft and do not merge parent #465 until the cross-runner proof and all required checks are green.


## IAOGPT resume — PR #469 artifact inspection — 2026-12-30T14:10:32.558Z

### Live state reconciliation

- `main` remains `484aaee3b343cd963682174ae67ed6c23c57ada8`; latest commits query shows no movement on main after that SHA.
- PR #469 remains draft/open at head `ceed6f65b1164960fecd7ce7d928a289d8678b8e`, based on PR #465 branch `fix/browser-libp2p-encrypters-and-consent-recovery`.
- PR #465 remains open, not draft, and unmerged. PR #464/#468 remain draft and stacked. No merges or changes to main were made.
- Exact PR #469 validation:
  - Python 3.12 and 3.13 both passed: [run 52766118610](https://github.com/alejandrofrigo/IAO/actions/runs/52766118610).
  - Container qualification passed: [run 52766118971](https://github.com/alejandrofrigo/IAO/actions/runs/52766118971).
  - Mobile Chromium identity flow passed on the pull_request run: [run 52766118739](https://github.com/alejandrofrigo/IAO/actions/runs/52766118739).
  - Quality gate passed: [run 52766118619](https://github.com/alejandrofrigo/IAO/actions/runs/52766118619).
  - Persistent worker contract passed: [run 52766118600](https://github.com/alejandrofrigo/IAO/actions/runs/52766118600).
  - The push-triggered mobile run [52766102100](https://github.com/alejandrofrigo/IAO/actions/runs/52766102100) failed, while the PR-triggered mobile run passed. Preserve this distinction; do not hide the push failure or conflate it with the PR validation result.
  - Browser federation run [52766118521](https://github.com/alejandrofrigo/IAO/actions/runs/52766118521) remains in progress because its two independent-peer jobs are still running. At refresh: peer A job `163319572357` is in its global discovery/Circuit Relay v2 E2E step; peer B job `163319572430` is still installing Chromium. The verifier job is gated on both peer jobs and has not yet been scheduled.
- Inspected relay-probe artifact [18246498181](https://github.com/alejandrofrigo/IAO/actions/runs/52766118521): result PASS for a public relay-candidate probe; it established one relay reservation and a WebRTC relay address on a discovered public peer, while the second candidate did not establish a reservation. The artifact explicitly says `discoveryOnly=true`, `enrollmentPerformed=false`, and `applicationMessagesSent=false`; this is not a federation membership or application-exchange result.
- Inspected local browser A/B artifact [18246787564](https://github.com/alejandrofrigo/IAO/actions/runs/52766118521): summary says PASS, two distinct browser peer IDs, mutual signed handshake and consent, signed message, 90 KB P2P artifact transfer with matching SHA-256, and reconnect/replay checks. It used out-of-band peer-card and offer/answer exchange within a single runner, so it is a local A/B integration test, not proof of two independent Internet operators. Peer telemetry reports browser storage persistence `persisted=false` in this environment; therefore do not promote its local restart/recovery assertions into independent durable remote replication.
- The relay-probe and local A/B artifacts were downloaded and inspected. No artifact from the two independent cross-runner peers exists yet.

### Current evidence ladder

- Public relay candidate observed and one relay reservation established: yes, via the probe artifact; no federation admission.
- Local browser peers authenticated with bilateral signed BASIC consent: yes, in the same-runner A/B test.
- Signed application message and 90 KB transfer: yes, local A/B only.
- Two independent cross-runner operators exchanging signed application messages: pending; E2E jobs still running.
- Independent durable remote replica and recovery after origin loss: not established.

### Next exact action

Refresh [run 52766118521](https://github.com/alejandrofrigo/IAO/actions/runs/52766118521) and its peer jobs. When both complete, inspect their per-peer artifacts and the verifier artifact. Require distinct peer identities, successful cross-runner connection, bilateral signed consent, signed application message exchange and artifact integrity before reporting cross-runner federation. If the verifier fails, inspect the peer logs and fix the next actual protocol defect on an isolated branch. Keep PR #469 and #465 unmerged until cross-runner evidence and required checks are complete. Do not claim durable replication without persistent remote storage across independent restarts and retrieval after origin loss.


## IAOGPT continuation — independent-runner E2E live review — 2026-12-30T14:13:50.510Z

- Refreshed live GitHub state: `main` remains `484aaee3b343cd963682174ae67ed6c23c57ada8`; PR #469 remains draft/open at `ceed6f65b1164960fecd7ce7d928a289d8678b8e`; parent PR #465 remains open/unmerged. No product branch was merged or modified.
- PR #469's standard validation remains green: Python CI [52766118610](https://github.com/alejandrofrigo/IAO/actions/runs/52766118610), container qualification [52766118971](https://github.com/alejandrofrigo/IAO/actions/runs/52766118971), PR mobile integration [52766118739](https://github.com/alejandrofrigo/IAO/actions/runs/52766118739), quality gate [52766118619](https://github.com/alejandrofrigo/IAO/actions/runs/52766118619), and persistent worker contract [52766118600](https://github.com/alejandrofrigo/IAO/actions/runs/52766118600). Separate push-triggered mobile run [52766102100](https://github.com/alejandrofrigo/IAO/actions/runs/52766102100) remains failed; retain this as a distinct unresolved signal.
- Browser federation E2E [52766118521](https://github.com/alejandrofrigo/IAO/actions/runs/52766118521) is still in progress. Relay probe, real model inference, and same-runner Chromium A/B jobs have completed successfully. Both independent-peer jobs `163319572357` (ubuntu-latest) and `163319572430` (ubuntu-22.04) have reached the actual `Run two independent browser peers through global discovery and Circuit Relay v2` step; neither has completed, failed, nor uploaded its peer artifact. Verifier is blocked on these jobs.
- Inspected the exact test implementation `tests/browser-nostr-signaling-e2e.mjs`. Each independent runner creates a fresh Ed25519 keypair and consent record, starts browser federation, and waits up to 120 seconds for a local relay reservation, then up to 600 seconds for cross-runner peer authentication, and 180 seconds for authenticated relay dialing. Subsequent gates require a signed application message, signed membership event replication, and an artifact transfer over the relay. The workflow caps each peer job at 25 minutes. Therefore a long-running peer job is not itself a pass; it is waiting for one of these explicit protocol gates.
- Important accreditation limit confirmed in `tests/verify-browser-nostr-artifacts.mjs`: even when the cross-runner verifier passes, it deliberately writes `accreditation.status=NOT_GRANTED`, `accreditedPeers=0`, and states that GitHub-hosted test runners do not prove independently controlled operators or persistent peer runtimes. This is the correct distinction and must remain.
- The prior same-runner A/B artifact remains a local integration test only. It does not replace independent-peer evidence and reports browser storage persistence unavailable in that environment.

### Next exact action

Continue polling [run 52766118521](https://github.com/alejandrofrigo/IAO/actions/runs/52766118521) until the independent-peer jobs complete or their 25-minute job timeout is reached. On completion, download both peer artifacts and the verifier artifact. If authentication times out, inspect each `failure.txt` and `logs.json` to identify whether the fault is Nostr rendezvous, relay reservation, stream authentication, or application protocol; correct only the evidenced cause on a new isolated branch. If the verifier passes, report cross-runner CI connectivity and signed exchange only, leaving operator accreditation and durable production replication ungranted. Keep PRs #465/#469 unmerged pending that evidence and required checks.


## IAOGPT resume — cross-runner relay failure isolated; diagnostic PR #470 — 2026-12-30T14:17:29.552Z

### Completed E2E evidence and exact failure

- Browser federation run [52766118521](https://github.com/alejandrofrigo/IAO/actions/runs/52766118521) has completed. Relay-candidate probe, browser model inference and same-runner A/B jobs passed; both independent-peer jobs failed; verifier failed.
- Independent peer A job [163319572357](https://github.com/alejandrofrigo/IAO/actions/runs/52766118521/job/163319572357), artifact [18248330939](https://github.com/alejandrofrigo/IAO/actions/runs/52766118521/artifacts/18248330939), and peer B job [163319572430](https://github.com/alejandrofrigo/IAO/actions/runs/52766118521/job/163319572430), artifact [18248101266](https://github.com/alejandrofrigo/IAO/actions/runs/52766118521/artifacts/18248101266), both failed at `TIMEOUT_CROSS_RUNNER_LIBP2P_CIRCUIT_RELAY_AUTHENTICATION`.
- Both logs independently show Nostr discovery, a distinct Ed25519 identity, remote identity/consent authentication over WebRTC DataChannel, public Circuit Relay v2 reservation, and exchange of relay addresses. Neither produced `LIBP2P_CIRCUIT_RELAY_AUTHENTICATED`, so no signed application message or P2P artifact transfer over the libp2p relay was proven.
- STUN reported some lookup/timeouts, but ICE reached connected and WebRTC peer authentication succeeded. Those STUN errors are not sufficient to explain the libp2p relay failure.
- A separate `NOSTR_SIGNAL_REJECTED: The stream has been reset` appeared. It is a signaling-path symptom, not proven to be the root cause of the failed libp2p circuit dial.
- The verifier artifact [18247058603](https://github.com/alejandrofrigo/IAO/actions/runs/52766118521/artifacts/18247058603) is diagnostic/incomplete, as expected when peer summaries were not produced. No cross-runner accreditation.
- A direct code inspection found that `bindChannel()` silently swallowed all errors from `receive()` and `receiveBinary()`. This hid errors from `acceptLibp2pRelayAddress()`, including signature/address validation or circuit-dial failures, so the precise failing substep was not observable from the original artifacts.

### Isolated diagnostic correction

- Created draft stacked PR #470: https://github.com/alejandrofrigo/IAO/pull/470
- Branch `debug/browser-relay-address-errors`, head `5f592154c39b7f76777552d46583e6e9e59a18aa`, based on PR #469 head `ceed6f65b1164960fecd7ce7d928a289d8678b8e`.
- The patch is diagnostic only: it surfaces rejected DataChannel control/binary message errors and emits explicit events for relay-address receipt, relay dial start and relay dial success. A contract test requires these events. It does not loosen authentication, consent, capability, storage, or accreditation rules.
- Validation for PR #470 head started:
  - CI [52768101895](https://github.com/alejandrofrigo/IAO/actions/runs/52768101895) queued.
  - Mobile integration [52768101853](https://github.com/alejandrofrigo/IAO/actions/runs/52768101853) running.
  - Quality gate [52768101852](https://github.com/alejandrofrigo/IAO/actions/runs/52768101852) pending.
  - Container qualification [52768101846](https://github.com/alejandrofrigo/IAO/actions/runs/52768101846) pending.
  - An earlier run on the intermediate commit was cancelled when the next commit superseded it; do not count it as a failed code check.
- Existing mainline scheduled P2P discovery evidence run [52768080277](https://github.com/alejandrofrigo/IAO/actions/runs/52768080277) was observed in progress and was left untouched.

### Next exact action

Refresh PR #470's checks and the newly triggered browser federation E2E. Inspect the newly emitted `PEER_MESSAGE_REJECTED`, `LIBP2P_RELAY_ADDRESS_RECEIVED`, `LIBP2P_RELAY_DIAL_STARTED`, and `LIBP2P_RELAY_DIALED` events. Use the first missing event or explicit rejection reason to isolate the actual fault, then implement a functional fix on a further isolated branch. Do not merge PR #470, #469, or #465 yet. Even a successful cross-runner CI proof must leave independent-operator accreditation and durable replication ungranted until persistent externally controlled runtimes and restart/source-loss recovery are demonstrated.


### Diagnostic PR #470 live validation refresh — 2026-12-30T14:17:56.465Z

- PR #470 remains open/draft at head `5f592154c39b7f76777552d46583e6e9e59a18aa`, based on PR #469's branch. No merge performed.
- Fresh browser federation E2E [52768131567](https://github.com/alejandrofrigo/IAO/actions/runs/52768131567) is active on this exact head. At refresh, relay-candidate probe, local model inference, and local Chromium A/B jobs were still running; independent-peer jobs are gated on the fresh relay probe and have not started yet.
- Fresh CI [52768131430](https://github.com/alejandrofrigo/IAO/actions/runs/52768131430), mobile integration [52768131495](https://github.com/alejandrofrigo/IAO/actions/runs/52768131495), quality gate [52768131453](https://github.com/alejandrofrigo/IAO/actions/runs/52768131453), and container qualification [52768131420](https://github.com/alejandrofrigo/IAO/actions/runs/52768131420) were in progress. Persistent worker contract [52768131416](https://github.com/alejandrofrigo/IAO/actions/runs/52768131416) passed.
- Mainline scheduled public P2P discovery run [52768080277](https://github.com/alejandrofrigo/IAO/actions/runs/52768080277) remains in progress and was not interrupted.
- Next: await fresh E2E peer artifacts; the diagnostic instrumentation should now expose whether remote relay address receipt occurs, whether the relay dial begins, and the exact rejection/dial failure reason if it does not.


## Scheduled execution update — 2026-12-30T14:48Z

### Live reconciliation

- Re-read this handoff from `ops/iaogpt-continuity` before inspection.
- Live `main` HEAD remains `484aaee3b343cd963682174ae67ed6c23c57ada8` (PR #467 merge). The commit metadata and push-run listing were fetched again. CI/quality/container/mobile runs associated with the checkpoint branch commit include cancelled attempts; IAO CI and several scheduled main workflows succeeded. Do not treat cancelled branch runs as mainline failures.
- Open PR search refreshed: #470, #469, #468, #465, #464, #463, #462, #451–#461, #449, #448, #445, #438, #443, #440, #436, #435, #402 and older items remain open. No PR was merged or modified in this execution.
- Open issues refreshed: #452 (native Iroh Mainline DHT + durable replication), #450 (productionize universal peer adapters), #370 (volunteer independent peer operators), #401 (new-chat BASIC admission), #118 (volunteer onion/persistent node operators), #30 (production closure), plus #112/#165/#166.

### Latest evidence-to-proposal run inspected

- Handoff workflow run: [52768494746](https://github.com/alejandrofrigo/IAO/actions/runs/52768494746), head `484aaee3b343cd963682174ae67ed6c23c57ada8`, completed successfully.
- Job `normalize-discovery-evidence` succeeded (job 163326918987). It downloaded discovery run 52768080277, normalized observations, pushed proposal-only records to branch `iaogpt-federation-evidence-feed` at commit `378a9e0`, and uploaded artifact ID 18248198252. ZIP SHA-256: `140f440299e000b38bb8b4d9e773241bf63cf761f36a2bdc84576ea0788a46ae`.
- Downloaded and inspected the ZIP. Discovery report: 88 discovered/persisted records; 28 authenticated transport peers; 4 connected bootstrappers; 41 attempts; 13 failures; 92 unsupported transport addresses. It explicitly says `discovery_only=true`, `enrollment_performed=false`, `capabilities_granted=[]`. Backup/restore report: 28 SQLite development events; audit chain OK; PostgreSQL not tested. Model probe is stale (2026-10-23), placeholder key not exercised, provider egress blocked/unknown. Proposal JSON is `PROPOSAL_ONLY_REQUIRES_CODE_REVIEW_AND_CI`; it does not modify source, enroll peers, or grant capabilities.

### Browser relay defect confirmed by fresh log inspection

- Re-fetched runs for PR #469 head `ceed6f65b1164960fecd7ce7d928a289d8678b8e`. Python CI, quality gate, persistent-worker contract, container qualification, and mobile browser runs succeeded. Browser federation A/B run [52766118521](https://github.com/alejandrofrigo/IAO/actions/runs/52766118521) failed: both independent-peer jobs failed and verifier failed with `EXPECTED_TWO_CROSS_RUNNER_PEERS:0`.
- Peer logs show Nostr relay signaling and signed BASIC identity/consent records were exchanged, WebRTC reached `connected`, and relay reservation/address publication was observed. The libp2p Circuit Relay authentication phase then timed out; one log includes `NOSTR_SIGNAL_REJECTED: The stream has been reset`, STUN DNS/binding errors, and the explicit `TIMEOUT_CROSS_RUNNER_LIBP2P_CIRCUIT_RELAY_AUTHENTICATION` error. A Nostr message delivered over relay signaling is not proof of a libp2p application stream or federation membership.
- Browser local storage reported `supported=true,persisted=false`; these ephemeral browser runners do not prove durable membership or storage.
- New draft PR #470 [diagnoses browser Circuit Relay handshake failures](https://github.com/alejandrofrigo/IAO/pull/470), stacked on #469. Its declared scope is diagnostic-only instrumentation for inbound browser message errors and remote relay address/dial events. Do not merge it independently or infer that it fixes the relay failure. Its checks must be refreshed on its exact head.

### Next exact action

Inspect PR #470's complete diff and exact-head checks, then inspect the newly exposed inbound control/binary handler errors and relay dial logs. Determine whether the reset is caused by protocol negotiation, relay address/PeerID binding, reservation expiry, or handler framing. Add only a minimal regression for the demonstrated cause; rerun the two-runner E2E and inspect both peer artifacts plus the verifier. Keep #469/#470 draft until the verifier proves two distinct cross-runner identities, bilateral signed consent, successful libp2p application-stream exchange, and all relevant checks pass. Separately continue the #451–#461 Iroh/Mainline chain only after dependency/diff review; no durable remote replica or source-loss recovery is yet proven. Preserve all active main workflows.


## IAOGPT continuation — libp2p control stream reset isolated; PR #471 — 2026-12-30T16:44Z

### Fresh PR #470 E2E evidence

- PR #470 head `5f592154c39b7f76777552d46583e6e9e59a18aa` remains draft/open. Its standard checks all passed on that exact head: Python CI [52768131430](https://github.com/alejandrofrigo/IAO/actions/runs/52768131430), mobile integration [52768131495](https://github.com/alejandrofrigo/IAO/actions/runs/52768131495), quality gate [52768131453](https://github.com/alejandrofrigo/IAO/actions/runs/52768131453), container qualification [52768131420](https://github.com/alejandrofrigo/IAO/actions/runs/52768131420), and persistent worker contract [52768131416](https://github.com/alejandrofrigo/IAO/actions/runs/52768131416).
- Browser federation E2E [52768131567](https://github.com/alejandrofrigo/IAO/actions/runs/52768131567) failed. Both peer jobs [163326239508](https://github.com/alejandrofrigo/IAO/actions/runs/52768131567/job/163326239508) and [163326239591](https://github.com/alejandrofrigo/IAO/actions/runs/52768131567/job/163326239591) failed; verifier job [163328557842](https://github.com/alejandrofrigo/IAO/actions/runs/52768131567/job/163328557842) failed. Artifacts: peer A [18248940804](https://github.com/alejandrofrigo/IAO/actions/runs/52768131567/artifacts/18248940804), peer B [18247174434](https://github.com/alejandrofrigo/IAO/actions/runs/52768131567/artifacts/18247174434), verifier [18249440164](https://github.com/alejandrofrigo/IAO/actions/runs/52768131567/artifacts/18249440164).
- Diagnostic events now prove both peers received relay addresses, began relay dialing, and emitted `LIBP2P_RELAY_DIALED`; subsequent control-protocol attempts failed with `The stream has been reset`. `PEER_MESSAGE_REJECTED` also recorded the reset. The E2E still timed out at `TIMEOUT_CROSS_RUNNER_LIBP2P_CIRCUIT_RELAY_AUTHENTICATION`; no `LIBP2P_CIRCUIT_RELAY_AUTHENTICATED`, signed application exchange, or successful artifact transfer was proven. Browser storage reported `supported=true,persisted=false`.

### Root cause isolated from code + API contract

- In `web/hostless-federation.js`, shared helper `sendLibp2pStreamChunks()` called `stream.close()` immediately after sending request bytes. Callers then attempted to read the signed hello response / acknowledgements from that same stream.
- The libp2p Stream interface for the connection API used by this runtime defines `close()` as closing both reading and writing, while `closeWrite()` half-closes only the local writable side and preserves the readable side. Reference: https://libp2p.github.io/js-libp2p/interfaces/_libp2p_interface.Stream.html. This matches the observed sequence: relay connection reached `LIBP2P_RELAY_DIALED`, but the bidirectional application control stream reset before its response could be read.
- This is a code/API-backed root-cause finding, not yet a verified fix. The next E2E must prove signed hello exchange in both directions.

### Isolated functional correction PR #471

- Created draft PR #471: https://github.com/alejandrofrigo/IAO/pull/471
- Branch `fix/browser-libp2p-half-close-stream`, head `c6c97b9f28665d51aa4598fc0c6fa2a07a71ee02`, stacked on PR #470 head `5f592154c39b7f76777552d46583e6e9e59a18aa`.
- Changed exactly two files:
  - `web/hostless-federation.js`: helper now requires `stream.closeWrite()` and awaits it, preserving the read side; it fails explicitly if half-close is unsupported.
  - `tests/test_browser_libp2p_webtransport_contract.py`: updates the contract and adds a regression assertion that the control request/response stream half-closes its write side.
- PR #471 created successfully and remains draft/open; not merged. Fresh head checks have started and are queued at inspection: Python 3.12/3.13, API contract, mobile Chromium, quality validation, Docker build, local Chromium A/B, relay candidate probe, real model inference and persistent worker contract. Runs include [52794391807](https://github.com/alejandrofrigo/IAO/actions/runs/52794391807), [52794391891](https://github.com/alejandrofrigo/IAO/actions/runs/52794391891), [52794391864](https://github.com/alejandrofrigo/IAO/actions/runs/52794391864), [52794391823](https://github.com/alejandrofrigo/IAO/actions/runs/52794391823), [52794392007](https://github.com/alejandrofrigo/IAO/actions/runs/52794392007), [52794391853](https://github.com/alejandrofrigo/IAO/actions/runs/52794391853). Additional duplicate push-triggered validation attempts exist; do not cancel any.

### Mainline and continuity safety

- `main` remains `484aaee3b343cd963682174ae67ed6c23c57ada8`; no product PR merged.
- Mainline scheduled P2P evidence run [52768080277](https://github.com/alejandrofrigo/IAO/actions/runs/52768080277) completed successfully. This is scheduled discovery evidence only, not a proof of admitted peers or durable replicas.
- PRs #465, #469, #470, and #471 remain unmerged; #470/#471 are draft and stacked. No accreditation change.

### Next exact action

Refresh PR #471's exact-head checks and cross-runner E2E. Inspect both peer logs and verifier artifacts. Confirm that `closeWrite()` allows the inbound handler to receive the complete request and the initiator to receive the signed hello response; then require bilateral libp2p authentication, signed application exchange and artifact transfer. If a new failure occurs, use its first explicit event/reason before changing code. Keep the stacked PRs draft and do not claim durable replication, independent-operator accreditation, or production. Preserve all active main workflows.


## IAOGPT resume refresh — 2026-12-30T17:00Z

- Re-read this continuity file before resuming; fetched current GitHub PR metadata and branch state.
- `main` remains `484aaee3b343cd963682174ae67ed6c23c57ada8`.
- PR #471 remains open/draft, head `c6c97b9f28665d51aa4598fc0c6fa2a07a71ee02`, base `5f592154c39b7f76777552d46583e6e9e59a18aa`, merged=false. It remains stacked on #470 and is not merged.
- Exact-head check refresh for `c6c97b9f28665d51aa4598fc0c6fa2a07a71ee02`: all 16 checks remain queued/pending; no completed check result and no fresh cross-runner peer proof yet. Run snapshots: 52794391807=queued, 52794391891=queued, 52794391864=queued, 52794391823=queued, 52794392007=queued, 52794391853=queued, 52794339614=queued, 52794339721=queued, 52794339629=pending, 52794339590=pending.
- No workflow was cancelled, restarted, or modified. No PR was merged. Keep waiting for exact-head validation; inspect both peer artifacts and verifier once E2E executes. Do not infer that the half-close fix works until the signed libp2p request/response handshake is observed.


## IAOGPT resume refresh — latest live queue inspection

- Re-read checkpoint and reconciled PR #471 exact head and workflow run collections for both `pull_request` and `push` events.
- `main` still `484aaee3b343cd963682174ae67ed6c23c57ada8`; PR #470 and #471 remain open/draft/unmerged. #471 head remains `c6c97b9f28665d51aa4598fc0c6fa2a07a71ee02`, base remains #470 head `5f592154c39b7f76777552d46583e6e9e59a18aa`.
- Exact PR-event runs: IAO CI [52794391891](https://github.com/alejandrofrigo/IAO/actions/runs/52794391891), mobile [52794392007](https://github.com/alejandrofrigo/IAO/actions/runs/52794392007), persistent-worker [52794391853](https://github.com/alejandrofrigo/IAO/actions/runs/52794391853), browser federation A/B E2E [52794391807](https://github.com/alejandrofrigo/IAO/actions/runs/52794391807), quality gate [52794391823](https://github.com/alejandrofrigo/IAO/actions/runs/52794391823), container qualification [52794391864](https://github.com/alejandrofrigo/IAO/actions/runs/52794391864): all still queued.
- Push-event duplicate runs: CI [52794339614](https://github.com/alejandrofrigo/IAO/actions/runs/52794339614) and container [52794339721](https://github.com/alejandrofrigo/IAO/actions/runs/52794339721) queued; quality [52794339629](https://github.com/alejandrofrigo/IAO/actions/runs/52794339629) and mobile [52794339590](https://github.com/alejandrofrigo/IAO/actions/runs/52794339590) pending. Exact-head check API still reports 16 checks queued/pending, zero completed.
- Interpretation: this is a GitHub Actions scheduling/runner queue delay, not a test failure and not a pass. No independent peer jobs have started, so there are no fresh peer artifacts or verifier result. Do not create further duplicate runs, rerun, cancel, or alter workflows to force progress. Preserve all existing attempts.
- No source changes or PR merges in this refresh. Continue by polling these same run IDs, then inspect exact-head results and cross-runner evidence once jobs actually start.


## IAOGPT resume refresh — job-level inspection

- Re-read continuity checkpoint and refreshed PRs #465/#469/#470/#471, main, PR and push run collections for #471 head `c6c97b9f28665d51aa4598fc0c6fa2a07a71ee02`.
- Main remains `484aaee3b343cd963682174ae67ed6c23c57ada8`. PR #465 open/not merged; #469/#470/#471 open, draft, not merged. #471 remains stacked on #470 with unchanged head/base.
- Inspected job-level state for all six PR-triggered workflows. E2E jobs `real-model-inference`, `relay-candidate-probe`, and `chromium-ab` are all queued. Python 3.12/3.13, API contract, Docker build, quality validation, mobile Chromium, and persistent worker contract jobs are also all queued. None has a start timestamp or completed conclusion.
- Inspected artifacts for all six PR-triggered runs: zero artifacts currently exist. No peer logs, signed handshake, or verifier evidence is available yet.
- Push-triggered duplicate runs remain queued/pending as recorded above. This supports the interpretation that the workflows have not begun, rather than having failed tests.
- No reruns, cancellations, workflow edits, source changes, or PR merges were performed. Continue polling existing runs; do not add duplicate work.


## Resumption update — 2026-12-30T17:29:58.822Z

### Live incorporation-path reconciliation

- Re-read this checkpoint and reconciled live GitHub state. `main` remains `484aaee3b343cd963682174ae67ed6c23c57ada8`; no main commit was added.
- PR #402 (automatic BASIC admission from the new chat) remains draft/open and stale/dirty; its bootstrap file explicitly has zero WSS relays and zero native endpoints. It cannot currently admit public visitors.
- PR #438 contains a previously completed cross-runner browser/Nostr E2E run [52437429049](https://github.com/alejandrofrigo/IAO/actions/runs/52437429049), but its branch is divergent from current main (282 commits ahead, 8 behind) and its PR is dirty. Do not merge it as-is.
- The current candidate is the stacked PR chain #445 → #465 → #469 → #470 → #471. PR #471 head is `c6c97b9f28665d51aa4598fc0c6fa2a07a71ee02`; it includes the newer multi-relay Nostr discovery, signed BASIC consent on the explicit New Chat action (first-send fallback), browser WebRTC, Circuit Relay v2 fallback, and the latest stream half-close correction. The bootstrap has four replaceable public Nostr relays and no native endpoints. Relay services are discovery/signaling transport only, not membership authorities.
- Exact-head validation for #471 remains queued at this inspection: browser federation A/B [52794391807](https://github.com/alejandrofrigo/IAO/actions/runs/52794391807), Python CI [52794391891](https://github.com/alejandrofrigo/IAO/actions/runs/52794391891), quality [52794391823](https://github.com/alejandrofrigo/IAO/actions/runs/52794391823), mobile [52794392007](https://github.com/alejandrofrigo/IAO/actions/runs/52794392007), container/API [52794391864](https://github.com/alejandrofrigo/IAO/actions/runs/52794391864), and persistent worker [52794391853](https://github.com/alejandrofrigo/IAO/actions/runs/52794391853). No jobs had started; do not claim results or accreditation.
- No product files, active workflows, PR bases, or main branch were changed in this inspection. In particular, do not create a duplicate branch/PR while this exact-head validation is queued.

### Next exact action

Refresh the six exact-head #471 workflows without rerunning or cancelling them. When they finish, inspect both independent peer artifacts and verifier output. Proceed only if the test proves distinct peer identities, bilateral signed BASIC consent, authenticated application messages, and successful verifier checks. If it fails, isolate the specific failure in the existing stacked branch and rerun only the affected workflow after the fix. Keep all PRs draft until their dependency chain and required checks are green; then integrate the smallest valid stack in order. Real-world operator accreditation and durable independent replication remain separate and must not be inferred from CI.


## Research and deployment decision — 2026-12-30

### Current live state rechecked

- Product main is still 484aaee3b343cd963682174ae67ed6c23c57ada8; the public Pages site is a GitHub-hosted mirror, not a decentralized origin.
- PR #471 remains draft/open/unmerged at c6c97b9f28665d51aa4598fc0c6fa2a07a71ee02, stacked on #470. All six exact-head workflows remain queued; the E2E jobs real-model-inference, relay-candidate-probe, and chromium-ab have not started and have emitted no artifacts. Do not merge or create a duplicate run to bypass this.
- The #471 candidate already has the most promising browser federation vertical slice: multi-relay Nostr signaling, WebRTC DataChannel, libp2p Circuit Relay v2 fallback, signed BASIC consent and bilateral Ed25519 handshake; it also attempts content-addressed model transfer from authenticated peers and verifies SHA-256 before caching/serving.
- Important remaining central-origin fallback: the model manifest pins Qwen2.5-0.5B to a Hugging Face URL when no authenticated peer provides the model artifact. The static web app and model manifest in this candidate are not yet published through IPFS. Main does not contain the candidate bootstrap/model manifest or its Nostr federation integration.
- The bootstrap candidate manifest records browserVerified:false; old relay observations must remain unverified seeds. No global peer membership, persistent independent operators, durable external replica or source-loss recovery is accredited.

### External technical research (official specifications/projects)

- libp2p documents browser-to-browser WebRTC, with relay-assisted signaling and WebRTC Data Channels; browsers cannot open arbitrary raw TCP/UDP sockets. A relay can be replaceable transport infrastructure, not a membership authority. Sources: https://libp2p.io/docs/webrtc and https://libp2p.io/docs/browser-connectivity.
- libp2p Kademlia DHT provides distributed peer and content routing: https://libp2p.io/docs/dht.
- Helia is a JavaScript IPFS implementation for browsers, Service Workers, Node.js and other runtimes. IPFS content addressing allows retrieval from multiple providers: https://helia.io/ and https://docs.ipfs.tech/how-to/ipfs-in-web-apps/.
- Browser IPFS has real constraints: browser networking is limited; browser nodes should not be assumed to provide reliably; bootstrap/delegated routing and gateway paths are replaceable routing aids, not storage guarantees. Persistent availability requires willing long-running providers and pinning/replication; IPFS does not guarantee content remains available by itself. Sources: https://docs.ipfs.tech/concepts/nodes/ and https://docs.ipfs.tech/concepts/persistence/.
- WebLLM can execute supported open models inside a browser using WebGPU with no inference server, and offers browser cache/IndexedDB/OPFS backends. This is a strong local-first inference option, but the initial model and app assets still need distribution; first download/cache is origin-scoped. Sources: https://github.com/mlc-ai/web-llm and https://web.dev/articles/ai-chatbot-webllm.
- Nostr relays store/forward signed events but do not guarantee delivery or retention, and relays do not replicate to each other by default. Use multiple operator-selectable relays only for replaceable bootstrap/signaling, never as the federation ledger or authority. Source: https://nostrcg.github.io/devguide/protocol/overview/.
- Petals demonstrates collaborative BitTorrent-style model-layer serving across participant nodes, useful as a research reference for larger distributed inference, but not a browser-only drop-in. Source: https://github.com/bigscience-workshop/petals.

### Selected implementation architecture

1. Browser-first local inference: package the inference runtime with the app; execute locally (current pinned Transformers/WASM path, with WebLLM/WebGPU as a separately qualified adapter). No mandatory inference API.
2. Verifiable model distribution: model weights and app release as content-addressed IPFS CARs; fetch from multiple independently operated providers via Helia/verified fetch; verify SHA-256/CID before use; peer-to-peer artifact transfer remains a fallback/acceleration path. No single Hugging Face origin, gateway, CDN, or pinning provider may be indispensable.
3. Open federation: libp2p identity + WebRTC/WebTransport/QUIC transports, DHT peer/content routing, replaceable multi-relay Nostr signaling, direct/manual peer exchange fallback. Relay discovery never grants membership.
4. Admission: explicit local operator consent, fresh bilateral Ed25519 challenge/response, BASIC-only capability, revocable lease; never auto-accredit from discovery or a transport handshake alone.
5. Persistence and resilience: independently operated peers retain their own signed event log and model/content replicas; require signed replica receipts, restart persistence, and retrieval after source peer disconnects.
6. Global publication: publish the same verified app CAR to multiple independent IPFS providers/peers and expose a content-addressed entrypoint; GitHub Pages may remain a temporary replaceable mirror only. Do not claim decentralized global deployment until the CID is independently retrievable without GitHub Pages or a single gateway.

### Immediate execution gates

- Preserve the six existing #471 workflows and inspect their artifacts as soon as the queue releases; do not merge the stacked PR chain until exact-head E2E and required checks pass.
- Then integrate the browser federation chain in dependency order, deploy the validated app, and test from at least two independently controlled devices/networks.
- Build and publish the app/model CAR to multiple independent IPFS peers, verify provider discovery and retrieval from more than one provider, and prove continued retrieval after one provider is stopped.
- Recruit/obtain explicit operator consent for at least two persistent external peers. Verify distinct PeerIDs, mutual signed BASIC consent, signed app messages, durable replica receipts and recovery after origin loss.
- No source files, product branches, PRs, deployments, paid services, or running workflows were changed by this research refresh. This section is an architecture and evidence decision, not a claim of deployment.


## Immediate status refresh — 2026-12-30

- Re-read this checkpoint, then reconciled live GitHub repository, PRs #465/#469/#470/#471, and exact-head workflow runs.
- `main` remains `484aaee3b343cd963682174ae67ed6c23c57ada8`; latest commit search returned that same SHA at the top. No product commit or deployment was made in this refresh.
- PR #471 remains open/draft/unmerged at head `c6c97b9f28665d51aa4598fc0c6fa2a07a71ee02`, based on #470 head `5f592154c39b7f76777552d46583e6e9e59a18aa`. #470, #469, and #465 are also open/unmerged; #470/#471 remain draft and stacked. Do not merge out of order.
- Rechecked all six exact-head #471 pull_request runs and their jobs/artifacts: E2E `52794391807`, Python CI `52794391891`, container/API `52794391864`, quality `52794391823`, mobile `52794392007`, persistent worker `52794391853`. All 10 jobs remain `queued`; zero artifacts exist. This is queue delay, neither a test failure nor a pass. No peer job has executed and no new signed peer evidence exists.
- No workflows were cancelled, restarted, or duplicated; no PR was merged; no source or product deployment was changed. Preserve these exact runs and continue polling them.
- Current truthful product status remains: public GitHub Pages chat is available as a hosted mirror; no independently retrievable IPFS app/model origin, two externally operated accredited peers, durable remote replica, or source-loss recovery has been proven. Do not represent IAOGPT as already 100% decentralized in production.
- Next action: refresh these same six runs; when jobs start/finish, inspect both peer logs and verifier artifacts. Only then proceed with fixes/integration. After validation, remove the mandatory Hugging Face model-origin fallback by distributing signed content-addressed app/model artifacts through multiple independent providers, then prove retrieval after provider loss. No paid resources without explicit authorization.


## Genesis Solo implementation update — 2026-12-30T18:29Z

- Re-read this checkpoint and reconciled live repository state before acting.
- Current product main remains `484aaee3b343cd963682174ae67ed6c23c57ada8`.
- PR #471 is still open/draft/unmerged at head `ebdfe36862f58f3e4f5b59de80fcbe234cde4fd5`. Its browser E2E run [52811259885](https://github.com/alejandrofrigo/IAO/actions/runs/52811259885) is still in progress: local browser/model/probe jobs passed, while independent-peer A/B jobs were running. Container/API run [52811260003](https://github.com/alejandrofrigo/IAO/actions/runs/52811260003) is also in progress. Do not cancel, restart, or supersede these runs.
- Created isolated branch `feat/genesis-solo-zero-peer-20261230` from current main and draft PR #472: https://github.com/alejandrofrigo/IAO/pull/472
- PR #472 head: `e1ee10c84b74c340645757247387165bbab475c9`. It adds:
  - `omega/genesis_mesh.py`: local Ed25519 genesis creation, self-verifying signed canonical record, idempotent zero-peer startup, local state permissions and symlink/tamper checks.
  - `tests/test_genesis_mesh.py`: five focused tests for zero-peer startup, idempotence, signature tampering, record tampering and symlink rejection.
  - `docs/federation/GENESIS_SOLO_ZERO_PEER.md`: scope and explicit limits.
- This is a real code proposal, not yet merged or runtime-validated. PR #472 exact-head workflows were triggered and are queued/pending; run IDs include CI [52813095458](https://github.com/alejandrofrigo/IAO/actions/runs/52813095458), quality [52813095272](https://github.com/alejandrofrigo/IAO/actions/runs/52813095272), container [52813095208](https://github.com/alejandrofrigo/IAO/actions/runs/52813095208), and mobile [52813095390](https://github.com/alejandrofrigo/IAO/actions/runs/52813095390). No PR #472 test result is claimed yet.
- PR #472 is intentionally separate from the stacked #471 transport work and based directly on main; it does not update main or merge anything.
- Scope limitation: Genesis Solo creates a local sovereign genesis and proves zero-peer initialization only. It does not itself provide local model inference, global discovery, connected peers, remote replication, or global federation. Those remain separate gates.
- Next action: inspect PR #472 checks and fix any test/runtime failures on that branch; concurrently preserve and inspect the already-running PR #471 peer E2E and container jobs. Do not merge either PR until all applicable checks and evidence are reviewed.


## Genesis Solo + P2P replication integration — 2026-12-30T18:56Z

- Reconciled live GitHub state. Main remains unchanged at `484aaee3b343cd963682174ae67ed6c23c57ada8`; no merge or deployment to main.
- PR #472 remains draft/open/unmerged, based directly on main. Current head: `891d17d7412c65a088383e1589534a77cc09f29d`. Link: https://github.com/alejandrofrigo/IAO/pull/472
- Genesis Solo now has a local-only CLI mode `--genesis-only`, initializes the same durable Ed25519 application identity used by the peer daemon, writes/verifies a signed local genesis record before daemon listeners/discovery, and can start with zero peers. The peer runtime exposes separate explicit CLI opt-ins for BASIC membership, encrypted replication, memory sync, and local shard-storage quota. No replication/storage is enabled by BASIC consent alone.
- Clean Python P2P install no longer bundles default bootstrap peer IDs or multiaddrs. Optional first-contact routes are operator-supplied through `IAO_LIBP2P_BOOTSTRAP_PEERS`; no route means local Genesis remains available and public DHT reports `BOOTSTRAP_UNAVAILABLE`. This is an intentional honest blocked state, not a global discovery success.
- P2P replication path in the daemon is integrated into its normal cycle: durable `ReplicationJournal` SQLite WAL, Noise/libp2p streams, signed X25519 key binding, Ed25519-signed E2E envelopes and acknowledgements, bilateral `federation.replication` capability, and separate encrypted shard replication/recovery gated by explicit storage consent/quota. Code path and tests are present; this does not yet prove remote independent durable replicas.
- Exact-head CI on #472, run [52816974570](https://github.com/alejandrofrigo/IAO/actions/runs/52816974570), passed Python 3.12 and 3.13: 1,690 passed, 9 skipped on each. The full-repository Ruff scan still reports 429 legacy findings; the job's focused checks passed and the CI job concluded success. Do not claim the entire repository is lint-clean.
- Exact-head quality gate [52816974032](https://github.com/alejandrofrigo/IAO/actions/runs/52816974032), container/API [52816974051](https://github.com/alejandrofrigo/IAO/actions/runs/52816974051), native P2P/Tor [52816974049](https://github.com/alejandrofrigo/IAO/actions/runs/52816974049), native loopback transport interoperability [52816974120](https://github.com/alejandrofrigo/IAO/actions/runs/52816974120), mobile Chromium [52816974342](https://github.com/alejandrofrigo/IAO/actions/runs/52816974342), portable peer package [52816974301](https://github.com/alejandrofrigo/IAO/actions/runs/52816974301), persistent worker [52816974047](https://github.com/alejandrofrigo/IAO/actions/runs/52816974047), and GitHub execution-node workflow [52816974037](https://github.com/alejandrofrigo/IAO/actions/runs/52816974037) passed. Pages publish [52816974062](https://github.com/alejandrofrigo/IAO/actions/runs/52816974062) also passed.
- Two workflow-level issues remain on exact head #472:
  1. Termux qualification [52816974531](https://github.com/alejandrofrigo/IAO/actions/runs/52816974531) failed because CLI options `--replication-consent`, `--memory-sync-consent`, and `--storage-quota-bytes` were registered twice. Corrected CLI blob prepared: `ec2a80b4b3fb09df8fc89942fb4dcbbb65854b21`.
  2. Public DHT evidence [52816974029](https://github.com/alejandrofrigo/IAO/actions/runs/52816974029) recorded `BOOTSTRAP_UNAVAILABLE`, 0 connected bootstrappers, 0 routing peers, 0 authenticated connections, then exited 2. This is the truthful zero-peer result, but the smoke workflow treated it as fatal. Prepared script blob `71cbee5c953a25de31ceb4bbab9c20424b83577e` makes this explicit state non-fatal while preserving the blocked evidence; workflow label update blob `32a1c5d5d1307afb1f7e86257b19df9e899b2a77`; regression test blob `afa859e9fc7f288e8f7538bd8c1f1bf1af936d63`.
- Additional prepared regression test blob `0ef15725d00895d78e794bc52bd009aad7888ce5` replaces source inspection with a real offline CLI invocation and verifies that each scope flag is registered exactly once.
- Do not commit these prepared blobs until all workflows from head #891 have completed. Peer distribution run [52816974058](https://github.com/alejandrofrigo/IAO/actions/runs/52816974058) still has Windows peer build in progress; preserve it.
- Cross-runner browser E2E from PR #471 [52811259885](https://github.com/alejandrofrigo/IAO/actions/runs/52811259885) failed with `TIMEOUT_CROSS_RUNNER_PEER_AUTHENTICATION`. Logs show ICE/STUN error 701 and failed WebRTC connection attempts; Nostr relay announcements/signalling worked, but no cross-runner authenticated app peers were verified. Earlier local browser AB and relay-free out-of-band tests remain CI evidence only, not external independent operators.
- Next action after the remaining Windows peer build finishes: commit the prepared CLI/smoke/regression fixes as one change, then re-run affected checks. Keep PR #472 draft and do not merge until all applicable checks pass. Then obtain two genuinely independent persistent operators for bilateral admission, signed app messages, durable remote replica receipts and source-loss recovery. No paid resources without explicit authorization.


## Genesis Solo validation refresh — 2026-12-30T19:05Z

- Reconciled the previous checkpoint with live branch state. Product `main` remains `484aaee3b343cd963682174ae67ed6c23c57ada8`; no merge or deployment to main.
- The Windows peer distribution build from the previous #472 head completed successfully: [run 52816974058](https://github.com/alejandrofrigo/IAO/actions/runs/52816974058), both package test and Windows native peer build passed.
- Diagnosed the Termux failure on the previous merge ref precisely: PR merge commit `8c01ec142cb319abcd67f6a9700ea12589da2830` contained duplicate consent option declarations and a duplicate `configure_runtime_consents` function. The branch correction is commit [1271ba07e03bc758b796e6842fcfbabe7ba4844](https://github.com/alejandrofrigo/IAO/commit/1271ba07e03bc758b796e6842fcfbabe7ba4844), which removes the duplicate declarations/function. The Termux qualification on that corrected head passed: [run 52818481147](https://github.com/alejandrofrigo/IAO/actions/runs/52818481147).
- Corrected-head checks passed: Python 3.12 and 3.13 [run 52818480739](https://github.com/alejandrofrigo/IAO/actions/runs/52818480739); quality [52818480692](https://github.com/alejandrofrigo/IAO/actions/runs/52818480692); mobile Chromium [52818480977](https://github.com/alejandrofrigo/IAO/actions/runs/52818480977); native transport interoperability [52818481267](https://github.com/alejandrofrigo/IAO/actions/runs/52818481267); portable package tests [52818480779](https://github.com/alejandrofrigo/IAO/actions/runs/52818480779); persistent worker [52818480880](https://github.com/alejandrofrigo/IAO/actions/runs/52818480880); Pages publish [52818480697](https://github.com/alejandrofrigo/IAO/actions/runs/52818480697); GitHub execution-node run [52818480792](https://github.com/alejandrofrigo/IAO/actions/runs/52818480792); container/API [52818480705](https://github.com/alejandrofrigo/IAO/actions/runs/52818480705); native P2P/Tor [52818480851](https://github.com/alejandrofrigo/IAO/actions/runs/52818480851). Container/API and native P2P/Tor both completed successfully.
- Public discovery workflow [52818480763](https://github.com/alejandrofrigo/IAO/actions/runs/52818480763) still fails its live discovery step because the zero-default-bootstrap policy produces `BOOTSTRAP_UNAVAILABLE`, with zero bootstrappers, zero routing peers, and zero authenticated connections. The evidence artifact is still emitted; this is an honest no-first-contact state, not a connectivity pass. The previous smoke script exits 2 for this state; the next code correction should record this as `BLOCKED` without aborting downstream contract tests or mislabelling it as success.
- One corrected-head workflow remains active at checkpoint time: Windows native peer distribution [run 52818480751](https://github.com/alejandrofrigo/IAO/actions/runs/52818480751), job `windows-peer-build` (`163497914342`). Do not push another product commit until it finishes, to preserve the run.
- Current PR #472 remains draft/open/unmerged. Genesis Solo local identity/genesis and offline zero-peer startup are implemented. No external independent peer, authenticated cross-operator session, durable remote replica, or source-loss recovery is accredited.
- Next exact action: wait for the active Windows build; then add a regression test that preserves `BOOTSTRAP_UNAVAILABLE` as an explicit blocked observation while allowing the workflow to continue running its local replication/consent/source-loss contract suites. Keep the PR draft until exact-head checks pass. For actual global connectivity, obtain at least two independent operator-controlled persistent peers and verify signed bilateral BASIC consent, signed application messages, durable replica receipts, restart persistence and recovery after source loss.


## Genesis Solo zero-bootstrap smoke correction — 2026-12-30T19:15Z

- Product `main` remains `484aaee3b343cd963682174ae67ed6c23c57ada8`; PR #472 remains draft/open/unmerged. Latest product branch head is `9e6d359750a02a0dfc29e06650f5880b55b08feb`.
- The Windows peer build that had blocked further pushes completed successfully on corrected-head run [52818480751](https://github.com/alejandrofrigo/IAO/actions/runs/52818480751). The prior corrected-head Termux run [52818481147](https://github.com/alejandrofrigo/IAO/actions/runs/52818481147) also passed.
- Added an explicit zero-bootstrap handling path in `scripts/p2p_public_discovery_smoke.py`: `BOOTSTRAP_UNAVAILABLE` remains in the JSON evidence, with zero bootstrappers/routing peers/authenticated connections, but exits zero so downstream local consent, replication and source-loss contract tests can still execute. Other unexpected discovery errors remain fatal. This is not a discovery success or connectivity accreditation.
- Added `tests/test_p2p_public_discovery_smoke.py` for the honest blocked result and for unexpected discovery errors remaining fatal.
- Replaced source-inspection-only Genesis Solo CLI coverage in `tests/test_iao_peer_runtime.py` with a real offline CLI invocation and added a parser-help regression requiring each separate consent/quota option to appear exactly once.
- Commit history on PR #472 branch: duplicate consent parser correction [1271ba07](https://github.com/alejandrofrigo/IAO/commit/1271ba07e03bc758b796e6842fcfbabe7ba4844); zero-bootstrap smoke behavior [ceff9907](https://github.com/alejandrofrigo/IAO/commit/ceff9907a60519a172e350ab75e75e4b19de543e) was immediately superseded because its inserted comment block contained escaped newline literals; final syntax-correct replacement is [9e6d3597](https://github.com/alejandrofrigo/IAO/commit/9e6d359750a02a0dfc29e06650f5880b55b08feb). Test commits [99885af3](https://github.com/alejandrofrigo/IAO/commit/99885af3094f451915d0b21c2837518cfb9fb07b) and [4dff8cc3](https://github.com/alejandrofrigo/IAO/commit/4dff8cc3dcbe12a677493be98991c34e7d864593) add the regressions described above.
- Exact latest-head validation was triggered and is queued/pending at checkpoint time: public P2P discovery [52819588255](https://github.com/alejandrofrigo/IAO/actions/runs/52819588255), Python CI [52819588375](https://github.com/alejandrofrigo/IAO/actions/runs/52819588375), Termux [52819588321](https://github.com/alejandrofrigo/IAO/actions/runs/52819588321), native P2P/Tor [52819588341](https://github.com/alejandrofrigo/IAO/actions/runs/52819588341), and quality gate [52819588269](https://github.com/alejandrofrigo/IAO/actions/runs/52819588269). Do not treat queued/pending as passed. Other runs from earlier intermediate commits remain in the Actions queue; do not cancel or supersede them.
- Verified current smoke script content from the branch: actual newline characters are present, no escaped-newline syntax corruption remains.
- Current architecture status: local Genesis Solo and local durable replication code are present; zero-bootstrap startup is intentionally supported. Public global discovery still has no first-contact route, and no independent external operators, cross-operator authenticated app messages, durable remote replica receipts, or source-loss recovery have been verified.
- Next exact action: preserve all current workflow runs and inspect latest-head public discovery, Python, Termux, native P2P/Tor and quality results. If all relevant code checks pass, proceed with the independent-operator peer-card/first-contact path without bundling mandatory seed IDs or endpoints; then require two genuinely independent persistent operators for signed bilateral BASIC consent, signed app exchange, durable replica receipts, restart persistence and source-loss recovery. Keep PR #472 draft until all required checks pass.


## Autonomous-continuity request and latest live reconciliation — 2026-12-30

- User authorized continued work on IAOGPT Genesis Mesh. This authorization does not create a persistent process between chat turns; no claim of continuous autonomous execution outside an active session is made.
- Re-read this continuity file and reconciled the live branch. Product branch `feat/genesis-solo-zero-peer-20261230` has advanced beyond the prior checkpoint to `e31c19461534d6b2d17b9d45991689f939fb67a3`, commit message: `Fix argparse help assertion for Genesis consent options`. PR #472 remains draft/open.
- Latest-head validation runs currently observed:
  - Python CI [52820491365](https://github.com/alejandrofrigo/IAO/actions/runs/52820491365): Python 3.12 and 3.13 queued.
  - Public P2P discovery [52820491532](https://github.com/alejandrofrigo/IAO/actions/runs/52820491532): in progress.
  - Termux qualification [52820491282](https://github.com/alejandrofrigo/IAO/actions/runs/52820491282): in progress.
  - Native P2P/Tor [52820491511](https://github.com/alejandrofrigo/IAO/actions/runs/52820491511): Python P2P, Rust edge daemon and Tor jobs in progress.
  - Quality gate [52820491549](https://github.com/alejandrofrigo/IAO/actions/runs/52820491549): in progress.
  - Native loopback transport [52820491518](https://github.com/alejandrofrigo/IAO/actions/runs/52820491518): in progress.
  - Mobile Chromium [52820491559](https://github.com/alejandrofrigo/IAO/actions/runs/52820491559): in progress.
- Inspected current discovery implementation: no bundled bootstrap addresses; operator-provided first-contact routes are optional and discovery records are inventory only. Discovery module explicitly does not execute peer code, grant capabilities, or enroll peers. Genesis Solo signs a local zero-peer genesis record. No independent external peer or remote replica evidence was surfaced by this inspection.
- Do not push another code change while the above validation jobs are active unless a concrete blocking defect is identified and the user-visible reason is documented; preserve the current run set.
- Next action: poll exact-head validation to completion; diagnose failures from logs, fix only verified defects, rerun affected checks. If all pass, implement and test an operator-controlled peer-card/first-contact exchange with strict signature, expiry, replay and transport binding validation, retaining zero-default-bootstrap. Then pursue two independent operator endpoints and verify bilateral consent, signed messages, durable remote replication and recovery. Do not merge #472 until all required checks pass. No paid infrastructure without explicit user approval.


## Autonomous-work authorization and live validation — 2026-12-30T19:12Z

- User authorized continued autonomous technical work on IAOGPT Genesis Mesh. Operational interpretation: proceed with repo inspection, implementation, tests and workflow monitoring without asking for routine step-by-step permission. This does not authorize paid spend, unsafe actions, bypassing operator consent, or pretending ChatGPT can run unattended between conversations.
- Current PR #472 branch head is `e31c19461534d6b2d17b9d45991689f939fb67a3` ("Fix argparse help assertion for Genesis consent options"). This follow-up commit corrected a false-positive test: argparse help includes an option name in its descriptive text as well as its declaration, so the test now counts only lines beginning with the option. The previous Python 3.12 failure at [run 52819588375](https://github.com/alejandrofrigo/IAO/actions/runs/52819588375) was this test-only assertion, not a duplicate parser registration in runtime code.
- On the latest PR merge ref, public discovery workflow [52820491532](https://github.com/alejandrofrigo/IAO/actions/runs/52820491532) completed successfully as an evidence-recording workflow. Its actual report SHA-256 is `f7123e68f495e0c8ed7905a55b472bacbabd617715fc0266dd3c5ddc313308ae`; observation status is still `BOOTSTRAP_UNAVAILABLE`, with 0 connected bootstrappers, 0 routing peers, 0 authenticated peers, 0 persisted peers, 0 relay candidates, and 0 application messages. AutoNAT status UNKNOWN because it requires two distinct connected peers; relay discovery has no candidates. Thus workflow success means the blocked state was accurately recorded, not that public discovery or federation connectivity succeeded.
- Latest-head validation at checkpoint: Python CI [52820491365](https://github.com/alejandrofrigo/IAO/actions/runs/52820491365) still running (both Python versions); Termux [52820491282](https://github.com/alejandrofrigo/IAO/actions/runs/52820491282) running; quality [52820491549](https://github.com/alejandrofrigo/IAO/actions/runs/52820491549) running; native P2P/Tor [52820491511](https://github.com/alejandrofrigo/IAO/actions/runs/52820491511), with Python P2P and Tor passed and Rust still running; loopback interoperability [52820491518](https://github.com/alejandrofrigo/IAO/actions/runs/52820491518) passed; mobile browser [52820491559](https://github.com/alejandrofrigo/IAO/actions/runs/52820491559) running; container/API [52820491371](https://github.com/alejandrofrigo/IAO/actions/runs/52820491371) running; portable package [52820491553](https://github.com/alejandrofrigo/IAO/actions/runs/52820491553) queued; persistent worker [52820491321](https://github.com/alejandrofrigo/IAO/actions/runs/52820491321) queued; Windows peer build [52820491375](https://github.com/alejandrofrigo/IAO/actions/runs/52820491375) running; autonomous self-review [52820491390](https://github.com/alejandrofrigo/IAO/actions/runs/52820491390) passed; Pages build passed but deploy skipped; persistent onion image/deploy skipped.
- Latest architecture inspection confirms zero bundled bootstrap addresses/PeerIDs. Existing operator-supplied first-contact multiaddrs and out-of-band peer-card exchange are documented as replaceable routes; discovery remains separate from admission. The daemon already has consent-gated durable replication, but no independent external peer has been authenticated and no remote durable replica receipt exists.
- Next actions: wait for all active latest-head workflows without cancelling or superseding; if checks pass, implement/test a bounded, signed, expiring operator peer-card import/export and explicit dial path (no mandatory seeds, no auto-membership, no automatic privilege grant). Then obtain two independently operated nodes and validate bilateral signed BASIC consent, signed application messages, durable replication receipts, restart persistence and source-loss recovery. Keep PR #472 draft until required checks pass.


## Latest live reconciliation — 2026-12-30T19:20Z

- Re-read this continuity file and reconciled it with live GitHub. The repository default branch is `main`; live `main` HEAD is still `484aaee3b343cd963682174ae67ed6c23c57ada8`. Branch `main` is not protected and reports no required status checks; do not treat this as a reason to bypass the project's own validation policy.
- PR #472 remains draft/open/unmerged at exact head `e31c19461534d6b2d17b9d45991689f939fb67a3`, base `main` at the SHA above.
- All 15 workflow runs associated with this exact PR head have completed. Across the 32 check runs, 25 concluded `success` and 5 concluded `skipped`; none failed or remain pending. Skipped checks are deployment/publication actions: production OCI image publishing, SSH/standalone deployment, Pages deployment, and package publish steps. Their skip status is not deployment evidence.
- Key exact-head runs:
  - Python CI: [52820491365](https://github.com/alejandrofrigo/IAO/actions/runs/52820491365), Python 3.12 and 3.13 both passed complete suites.
  - Public P2P discovery: [52820491532](https://github.com/alejandrofrigo/IAO/actions/runs/52820491532), workflow passed as evidence collection only.
  - Native P2P/Tor: [52820491511](https://github.com/alejandrofrigo/IAO/actions/runs/52820491511), Python federation, Rust edge daemon tests/build, and Tor checks passed.
  - Termux: [52820491282](https://github.com/alejandrofrigo/IAO/actions/runs/52820491282) passed.
  - Native loopback transport: [52820491518](https://github.com/alejandrofrigo/IAO/actions/runs/52820491518) passed.
  - Mobile Chromium: [52820491559](https://github.com/alejandrofrigo/IAO/actions/runs/52820491559) passed.
  - Container/API: [52820491371](https://github.com/alejandrofrigo/IAO/actions/runs/52820491371) passed; images were built for qualification only, not published.
  - Windows peer build: [52820491375](https://github.com/alejandrofrigo/IAO/actions/runs/52820491375) passed; publish steps skipped.
- Inspected exact public discovery artifact `18269766705` from run `52820491532`. It records `BOOTSTRAP_UNAVAILABLE`, `NO_PEER_PATH`, zero connected bootstrappers, zero routing peers, zero authenticated connections, zero persisted peers, zero relay candidates, zero remote application messages, no enrollment and no capability grants. Report SHA-256: `f7123e68f495e0c8ed7905a55b472bacbabd617715fc0266dd3c5ddc313308ae`. Thus the discovery workflow's green status is only a successful honest blocked observation.
- Inspected signed replication contract artifact `18269013054`: 57 tests, 0 failures, 0 errors, 0 skipped. These are protocol/unit/loopback contracts; they do not establish an independently operated remote replica.
- Current implementation explicitly supports zero-peer Genesis Solo and optional operator-provided first-contact multiaddrs; it documents out-of-band peer-card exchange but this inspection has not yet established a complete signed peer-card import/export implementation.
- No external independent operators, cross-operator authenticated app messages, durable remote replica receipt, persistence across independent node restart, or source-loss recovery are accredited. No product branch changes or merges were made during this reconciliation.

### Next exact action

Inspect existing peer-card/address-exchange and identity-binding modules, then implement the smallest bounded operator-controlled signed peer-card export/import and explicit dial path only if no complete implementation exists. Require signature validation, expiry, replay resistance, canonical identity/transport binding, address bounds, and explicit local plus remote BASIC consent. Keep all default peer/bootstrap lists empty; discovery must never auto-enroll or grant capabilities. Add adversarial tests and run targeted plus full exact-head validation on the isolated PR branch. Do not claim global federation or remote replication until two independent persistent operators produce external signed evidence and successful source-loss recovery. Keep PR #472 draft; no paid infrastructure without explicit authorization.


## Peer-card protocol inspection — 2026-12-30T19:22Z

- Inspected the exact PR #472 branch implementation in `web/hostless-federation.js`, `web/iaogpt-gpt.js`, `omega/libp2p_discovery.py`, `omega/persistent_independent_peers.py`, and related tests.
- A browser peer-card/offline pairing feature already exists; do not create a duplicate implementation.
- Current browser `createPeerCard()` exports only `protocol`, `peerId`, and raw public key. `validatePeerCard()` checks protocol, field types, public-key-to-PeerID digest, and rejects self-identity. It does not currently verify a card signature, issued/expiry time, nonce/replay state, or signed address/transport binding.
- The browser UI already has explicit operator actions to generate/copy a peer card, create an offline offer, accept an offer, and apply an answer. The subsequent data-channel handshake signs a challenge and carries the signed BASIC consent record; membership is not inferred from the peer card alone.
- Existing libp2p path separately validates peer-bound multiaddrs and persistent independent peer records, but no signed peer-card envelope was found in the inspected files. The browser WebRTC peer card and libp2p address exchange are distinct paths and should not be conflated.
- No code was changed in this inspection. PR #472 remains draft/open/unmerged at `e31c19461534d6b2d17b9d45991689f939fb67a3`.

### Refined next exact action

Harden the existing browser peer-card and offline offer/answer envelope rather than introducing a parallel protocol: sign canonical card/offer/answer bodies with the Ed25519 identity; add bounded issuance/expiry and nonce; verify signer-key-to-PeerID binding, recipient binding, expiry, and replay before applying SDP; persist consumed invitation nonces safely; retain the existing bilateral signed BASIC handshake as the only admission gate. Do not put private keys in cards, do not treat a card as consent or membership, and do not add mandatory peers/relays. Add tamper, expiry, replay, wrong-recipient, identity-substitution and valid round-trip tests. Separately evaluate whether a compatible signed address field belongs in the native libp2p peer-card path; never mix browser SDP with native multiaddrs. Keep changes isolated and preserve all unrelated workflows.


## Native peer-record boundary inspection — 2026-12-30T19:26Z

- Reconciled live state again: PR #472 remains open/draft/unmerged at `e31c19461534d6b2d17b9d45991689f939fb67a3`; `main` remains `484aaee3b343cd963682174ae67ed6c23c57ada8`. All 15 pull_request workflows for the PR head remain completed/success.
- Inspected `omega/persistent_independent_peers.py`: it is a local registry written only after live libp2p identity handshake and bilateral Ed25519 consent exchange. It stores validated peer-bound multiaddrs, application public key, capabilities, lease, and protocol-verified status; it is not itself a portable signed peer-card format.
- Inspected `omega/federation_identity.py`: native Ed25519 identity persists locally with restrictive file permissions; public identity is derived from the raw public key. Inspected `omega/peer_install_authorization.py`: install grants are domain-separated Ed25519 signed and node-scoped, but they authorize release deployment only and must not be repurposed as federation membership consent.
- Therefore keep the native libp2p path distinct from the browser WebRTC path. Any native portable invitation needs a separate narrowly scoped schema and signature domain, and must not grant install, storage, memory, or execution capabilities. Existing registry remains post-authentication state only.
- No code or PR branch was modified in this inspection. No live independent peer has been added or accredited.

### Next implementation unit

Harden the browser's existing offline invitation envelope first, because its manual first-contact path is already wired into the product. Add a signed, expiring, recipient-bound envelope and durable nonce replay claim without changing the existing BASIC consent handshake. Then add a separate native invitation schema only if a real operator-driven libp2p first-contact path requires it. Test valid exchange, tampering, expiry, wrong recipient, replay after browser restart, and ensure invitation alone never creates membership or capabilities. Maintain zero mandatory bootstrap peers and keep PR #472 separate until checks and review are complete.


## Signed browser invitation implementation — 2026-12-30

- Reconciled the live PR #472 and re-read this checkpoint before continuing. PR #472 remains draft/open/unmerged at head `e31c19461534d6b2d17b9d45991689f939fb67a3`; `main` base SHA remains `484aaee3b343cd963682174ae67ed6c23c57ada8`. All 15 workflow runs associated with the previous exact head were completed successfully; this new implementation commit has not yet been validated.
- Updated only `web/hostless-federation.js` on the existing PR #472 branch. New commit: `fbf26e67c3a1a7ffb5811a4d6c93fdc0eb1947a0`; file blob: `8fe80e3bc0b81b54002e56b53d9e7f14d9b5ce96`.
- The existing manual WebRTC invitation path now creates version-2 Ed25519-signed envelopes. The signed canonical body binds protocol, offer/answer kind, sender PeerID, recipient PeerID, issuance/expiry, a 192-bit random nonce, reply-to offer nonce, and SDP description. Signature input is domain-separated with `IAOGPT_OFFLINE_INVITATION_V2`.
- Verification checks signature, public-key-derived sender identity, intended recipient, kind, time bounds (10-minute maximum lifetime, 30-second future skew), and answer-to-offer nonce binding. A nonce is atomically claimed in the existing IndexedDB `seen` object store using unique `add`; duplicate claims reject as replay. No private key is exported in an invitation.
- The existing signed bilateral BASIC consent handshake remains unchanged and is still the only admission gate. Invitation validation does not itself enroll a peer or grant capabilities. Native libp2p peer records remain a separate protocol.
- Validation limitation: no targeted browser contract or adversarial runtime tests have yet been added or run for the new envelope. The previous green workflow results apply only to the previous head and must not be attributed to this new commit. The branch needs targeted tests for round trip, tampering, expiry, wrong recipient, identity substitution, replay across reload, and no membership/capability before any merge decision.
- No independent remote peer, durable remote replica, or source-loss recovery is established by this code change. No main branch change or merge was made.

### Next exact action

Inspect the browser test harness and add focused adversarial tests for the v2 invitation envelope, including IndexedDB replay persistence across a fresh instance. Run the focused tests and all PR #472 workflows on the new exact head; inspect results and artifacts before changing any accreditation. Keep PR #472 draft until validation and review are complete.


## Signed invitation adversarial coverage and validation handoff — 2026-12-30

- PR #472 latest branch head: `43813b199acfdd30dedc0243d9a55499d8becef9`; remains open/draft/unmerged. Base `main` SHA remains `484aaee3b343cd963682174ae67ed6c23c57ada8`.
- Added contract assertions in `tests/test_federation_invitation_contract.py` and extended `tests/browser-federation-e2e.mjs` to exercise: SDP tampering, wrong recipient, signed-but-expired invitation, duplicate offer replay, and replay rejection from a fresh transport instance using the same persistent IndexedDB store. Latest test-file commits are in the PR head above.
- Important workflow scheduling observation: several pushes made while PR checks were active caused GitHub Actions to mark earlier branch attempts `cancelled` under the repository's workflow concurrency behavior. These cancellations were automatic; no manual cancellation action was issued. This is not evidence of test failure, but those runs cannot be counted as passing. Stop further PR-branch pushes until the current final-head validation set has completed, to avoid superseding it again.
- Current workflow set is associated with the PR synthetic merge ref whose `head_sha` is `d5dc68a3ddfd4001c5484b0f6941cd99b06798a9` (the branch head itself is `43813b199acfdd30dedc0243d9a55499d8becef9)). Latest listed runs include browser federation A-B E2E `52822279380` (queued), native transport interoperability `52822279235` (in progress), public discovery `52822279287` (queued), native P2P/Tor `52822279286` (queued), persistent worker `52822279243` (queued), and Termux `52822279302` (queued). Several other runs for the same latest synthetic ref were still queued or were cancelled by concurrency; refresh before reporting final status.
- No workflow result yet establishes that the newly added adversarial invitation tests pass. Inspect the latest browser E2E run and Python/quality/mobile suites after completion. If the new E2E test fails, fix the precise cause only after all current runs finish; then allow one complete validation pass without further branch writes.
- No merge, production deployment, independent remote peer accreditation, or durable remote replication claim. The continuity file was updated and must be fetched back for verification after this commit.


## Latest validation result and exact browser failure — 2026-12-30

- Re-read this continuity file and reconciled PR #472 live: open, draft, unmerged; branch head `43813b199acfdd30dedc0243d9a55499d8becef9`; base `main` SHA `484aaee3b343cd963682174ae67ed6c23c57ada8`.
- Latest synthetic PR workflow head `d5dc68a3ddfd4001c5484b0f6941cd99b06798a9`:
  - Browser federation A-B E2E run `52822279380`: FAILURE. Job `163510763016`, step “Run isolated browser A-B federation test”. Log reports `ReferenceError: g is not defined` in the inline `b64` helper at `tests/browser-federation-e2e.mjs:208`. This is a test helper defect before expiry/replay checks complete; do not attribute it to the protocol itself.
  - Native peer transport interoperability `52822279235`: SUCCESS.
  - Termux qualification `52822279302`: SUCCESS.
  - Persistent worker contract `52822279243`: SUCCESS.
  - Public P2P discovery `52822279287`: SUCCESS as a workflow, but not proof of live independent peers; inspect its artifact before any network claims.
  - Native P2P/Tor run `52822279286`: still QUEUED at last observation.
  - Several CI/quality/build/publish/deployment runs for this synthetic head were CANCELLED by concurrency; do not count them as passing.
- Exact faulty test helper currently contains regex literals `/\\\\+/g` and `/\\\\//g` in the fetched JS source; the second is parsed such that `g` becomes an identifier. Correct with non-regex replacement such as `.replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "")`. Also verify the test's signature uses the exact production domain-separated canonical serialization, not `JSON.stringify`, when constructing a valid expired envelope. The expiry precheck currently runs before signature verification, but tests should still be semantically accurate.
- Do not edit PR branch while any latest-head workflows remain queued/in progress. Once all settle, fix this precise browser test helper and strengthen negative cases: wrong-recipient should be a genuinely signed envelope for another recipient, identity substitution must be rejected, and fresh-instance replay test must open the same IndexedDB database with the real persistent schema. Then trigger one validation pass and do not push again until it completes.
- No merge, deployment, independent peer accreditation, or durable remote replication proof. `main` unchanged.


## Resume inspection — 2026-12-30T19:23Z

- Re-read this checkpoint and reconciled live PR #472. It remains open, draft, and unmerged. Current branch head is `43813b199acfdd30dedc0243d9a55499d8becef9`; base `main` remains `484aaee3b343cd963682174ae67ed6c23c57ada8`.
- Current PR synthetic merge ref is `d5dc68a3ddfd4001c5484b0f6941cd99b06798a9`. Of 16 workflow runs, 3 succeeded, 1 failed, 11 were cancelled, and 1 remained in progress at 19:23Z. The in-progress native P2P/Tor run is [52822279286](https://github.com/alejandrofrigo/IAO/actions/runs/52822279286); do not write to the product branch until it settles, to avoid further concurrency cancellation.
- Browser federation A-B E2E [52822279380](https://github.com/alejandrofrigo/IAO/actions/runs/52822279380) failed in the test helper before completing the invitation adversarial checks: `ReferenceError: g is not defined` at `tests/browser-federation-e2e.mjs:208`, inside the base64url helper. Exact job log confirms this is a test harness syntax/escaping defect, not evidence that the invitation protocol passed or failed its intended adversarial checks.
- The source currently contains over-escaped regex literals in that helper: `.replace(/\\\\+/g, ...)` and `.replace(/\\\\//g, ...)`. Replace them with literal-safe `.replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "")` when the active workflow has completed. Also align the expired-envelope test signature with the production canonical serializer and exact domain separator; currently it signs `JSON.stringify(expired.body)`, which may not match production canonicalization. Review the wrong-recipient case because it mutates the signed body without re-signing; it proves tamper rejection, not a distinct validly signed wrong-recipient scenario.
- Native peer transport interoperability [52822279235](https://github.com/alejandrofrigo/IAO/actions/runs/52822279235) and Termux qualification [52822279302](https://github.com/alejandrofrigo/IAO/actions/runs/52822279302) succeeded. Persistent worker contract [52822279243](https://github.com/alejandrofrigo/IAO/actions/runs/52822279243) succeeded. Public discovery evidence workflow [52822279287](https://github.com/alejandrofrigo/IAO/actions/runs/52822279287) succeeded as a workflow only; inspect its artifact before making any claim about live peers.
- No product code was changed during this inspection. No merge or deployment was performed. There is still no accredited independent remote peer or durable remote replica.

### Next exact action

Wait for native P2P/Tor run `52822279286` to complete without modifying the product branch. Then correct the browser test helper and signature construction on the existing PR #472 branch, strengthen wrong-recipient and identity-substitution cases, run one complete validation pass on the resulting exact head, and inspect all artifacts. Keep PR #472 draft until the full required validation is complete. Do not claim global federation, remote replication, or continuous runtime without independent operator evidence.

## Browser invitation test correction — 2026-12-30

- Reconciled live PR #472: head 43813b199acfdd30dedc0243d9a55499d8becef9; the native P2P/Tor run 52822279286 completed successfully. Previous validation set still included browser E2E failure and multiple cancelled checks, so it was not a complete pass.
- Corrected tests/browser-federation-e2e.mjs on the existing PR branch in commit 7fad13fe104251439011c8de6775ac68c15545d7:
  - Removed the malformed regex-based base64url helper that caused ReferenceError: g is not defined.
  - Wrong-recipient envelope is now re-signed by the actual sender's Ed25519 private key after changing the recipient, so this is a validly signed wrong-recipient case rather than merely a tampered signature.
  - Added public-key substitution rejection test.
  - Expired envelope is now re-signed by the original sender with the same domain-separated canonical JSON serialization as production (IAOGPT_OFFLINE_INVITATION_V2 plus literal backslash-n).
- Fetched the updated file back and inspected the corrected test block. No production implementation code changed in this step.
- New exact-head validation has started. Chromium A-B workflow is 52824475635; Python 3.12/3.13, quality/validate, native P2P/Tor, mobile, Termux, package/build and other checks are queued/in progress. A duplicate event also created an older workflow set; do not count queued/in-progress checks as passes and do not push any further product-branch commits while these runs are active.
- PR #472 remains open, draft, and unmerged. main remains 484aaee3b343cd963682174ae67ed6c23c57ada8. No merge or deployment was performed.
- No independent remote operators, live global federation, or durable remote replica have been accredited.

### Next exact action
Wait for all latest-head checks to settle, especially Chromium A-B 52824475635. Inspect logs and artifacts for every failure and verify exact SHA association. Do not make another product-branch write until the complete current validation set finishes. If any defect is found, fix only that defect and then run one full clean validation pass. Keep PR #472 draft until required validations pass.

## Browser invitation tamper-test diagnosis — 2026-12-30T19:36Z

- Reconciled PR #472: open/draft/unmerged; product branch head remains `7fad13fe104251439011c8de6775ac68c15545d7`; main remains `484aaee3b343cd963682174ae67ed6c23c57ada8`.
- Exact-head workflow results refreshed:
  - Browser federation A-B E2E [52824475635](https://github.com/alejandrofrigo/IAO/actions/runs/52824475635): failed in the invitation tamper assertion.
  - Native peer transport interoperability [52824475545](https://github.com/alejandrofrigo/IAO/actions/runs/52824475545): success.
  - Termux federation peer qualification [52824475406](https://github.com/alejandrofrigo/IAO/actions/runs/52824475406): success.
  - Persistent worker contract [52824475384](https://github.com/alejandrofrigo/IAO/actions/runs/52824475384): success.
  - Mobile browser integration [52824475420](https://github.com/alejandrofrigo/IAO/actions/runs/52824475420): success.
  - Public P2P discovery evidence [52824475396](https://github.com/alejandrofrigo/IAO/actions/runs/52824475396): workflow success only; inspect artifact before making any live-peer claim.
  - Quality gate [52824475838](https://github.com/alejandrofrigo/IAO/actions/runs/52824475838): success.
  - Persistent onion deployment [52824475506](https://github.com/alejandrofrigo/IAO/actions/runs/52824475506): success; does not establish an externally reachable persistent independent peer.
  - Portable peer package [52824475445](https://github.com/alejandrofrigo/IAO/actions/runs/52824475445): success.
  - Autonomous self-review [52824475559](https://github.com/alejandrofrigo/IAO/actions/runs/52824475559): success.
  - Pages [52824475737](https://github.com/alejandrofrigo/IAO/actions/runs/52824475737): success.
  - Native P2P/Tor [52824475442](https://github.com/alejandrofrigo/IAO/actions/runs/52824475442), GitHub Execution Node [52824475387](https://github.com/alejandrofrigo/IAO/actions/runs/52824475387), peer distribution publish [52824475432](https://github.com/alejandrofrigo/IAO/actions/runs/52824475432), IAO CI [52824475418](https://github.com/alejandrofrigo/IAO/actions/runs/52824475418), and container qualification [52824475601](https://github.com/alejandrofrigo/IAO/actions/runs/52824475601) were still in progress at the refresh. Do not count them as passed.
- Browser failure log: job [163518230774](https://github.com/alejandrofrigo/IAO/actions/runs/52824475635/job/163518230774), step `Run isolated browser A-B federation test`, error `OFFLINE_INVITATION_TAMPER_NOT_REJECTED` at test line 200. Artifact [18271009726](https://github.com/alejandrofrigo/IAO/actions/runs/52824475635/artifacts/18271009726), SHA-256 `835b60107f436e03ac2395de1c8222a98f7c6986214b0249b612b5c3e08e71c1`.
- Source inspection of `web/hostless-federation.js` shows tampered signatures are rejected with `OFFLINE_INVITATION_SIGNATURE_INVALID`; test line 198 currently returns true only for `OFFLINE_INVITATION_INVALID_OR_EXPIRED`. Therefore the observed failure is a test expectation mismatch, not evidence that tampering was accepted. Correct the assertion to require the signature-invalid error (and optionally explicitly assert the error code), while preserving a separate malformed/expired case. The wrong-recipient and expiry tests also currently only accept `OFFLINE_INVITATION_INVALID_OR_EXPIRED`, consistent with their pre-signature structural/time guards.
- No product branch write was made during this inspection. Do not modify PR #472 until the remaining exact-head workflows settle, to avoid automatic concurrency cancellations. Then correct only the test assertion and run a clean full validation pass.
- No independent remote operator, global federation, durable remote replica, or source-loss recovery is accredited.


## Genesis Solo invitation-test correction — 2026-12-30T19:42Z

- Reconciled PR #472 live: open/draft/unmerged; base main SHA remains `484aaee3b343cd963682174ae67ed6c23c57ada8`.
- Product branch head advanced to `64b624d407928cf2ccf3a294d4dc7a1bc69e8f41` in two narrow commits:
  - `fd4815c0d47f7adab672ba85edeb4fa127a8a90c`: changed the tampered invitation E2E assertion to require the production error `OFFLINE_INVITATION_SIGNATURE_INVALID`. The previous test only accepted `OFFLINE_INVITATION_INVALID_OR_EXPIRED`, so it failed despite the implementation's explicit signature rejection.
  - `64b624d407928cf2ccf3a294d4dc7a1bc69e8f41`: made the Python source contract check the domain-separator token count (at least twice) instead of depending on fragile backslash escaping.
- Both updated files were fetched back from the live branch and inspected:
  - `tests/browser-federation-e2e.mjs`, blob `90a97f8a1665dfa9e80ee36a6ab23e7e49aa4040`.
  - `tests/test_federation_invitation_contract.py`, blob `589153725a1cba440ea48dd3dbdf4aeb065f05cf`.
- New exact-head validation is run [52825824314](https://github.com/alejandrofrigo/IAO/actions/runs/52825824314), head SHA `64b624d407928cf2ccf3a294d4dc7a1bc69e8f41`. At 19:42Z, all 3 jobs (`tor-config-and-python`, `rust-edge-daemon`, `python-p2p-federation`) were queued; the commit's check suite showed 24 queued and 2 in progress, with 1 skipped. No checks are counted as passed yet.
- Previous exact-head run [52824475635](https://github.com/alejandrofrigo/IAO/actions/runs/52824475635) failed in the tamper assertion. Python 3.12/3.13 and API contract runs also failed only at the brittle domain-separator contract assertion after 1,694 tests passed and 9 were skipped. Container qualification's Docker build passed; API contract job had the same single assertion failure. The new changes address these exact failures, but only fresh validation can confirm the correction.
- No production runtime code was changed in these two commits. Genesis Solo implementation and manual signed browser invitation flow remain as previously described. Browser A/B still uses ephemeral local test peers; this is a transport regression test, not proof of persistent global federation.
- No merge or deployment. PR #472 remains draft. Main remains unchanged. PR #471 is separate and was not modified.

### Next exact action

Wait for all checks on exact head `64b624d407928cf2ccf3a294d4dc7a1bc69e8f41` to settle. Inspect the browser E2E and Python/API failures first, then inspect all remaining jobs and artifacts. If the fixes pass, proceed to the next functional Genesis Mesh slice: exercise and harden native operator-supplied first-contact discovery/connection without bundled bootstrap peers, keeping local Genesis Solo independent of network availability. Do not merge until all required checks pass; do not use two-operator accreditation as a general development gate.


### Exact-head validation progress refresh — 2026-12-30T19:41:55Z

- Rechecked all check runs for PR #472 head `64b624d407928cf2ccf3a294d4dc7a1bc69e8f41`.
- Current snapshot: 5 checks completed successfully (`test`, `build`, persistent deployment controller validation, peer package, and invitation contract); 17 checks in progress; 4 queued; 4 intentionally skipped. No failed check at this refresh. These are intermediate results, not a complete validation pass.
- The Chromium A/B E2E, Python 3.12/3.13 suites, API contract, native P2P/Tor, public DHT discovery, and platform/runtime checks remain active or queued. Do not push another product commit until they settle.
- Next: refresh the same exact-head checks, inspect any failures and the public-discovery artifact, then update this checkpoint with final results. Do not infer persistent global operation from CI jobs or ephemeral test peers.


## Browser federation E2E runtime defect — 2026-12-30T19:45Z

- Exact prior head `64b624d407928cf2ccf3a294d4dc7a1bc69e8f41` validation exposed a new concrete browser test defect: Playwright v1 current `page.evaluate` accepts one argument payload, but `tests/browser-federation-e2e.mjs` passed multiple positional arguments.
- Failure evidence: browser A-B run [52825824355](https://github.com/alejandrofrigo/IAO/actions/runs/52825824355), job [163522812545](https://github.com/alejandrofrigo/IAO/actions/runs/52825824355/job/163522812545), error at line 201: `Too many arguments. If you need to pass more than 1 argument to the function wrap them in an object.`
- Fixed all three multi-argument evaluate calls in one narrow test-only commit:
  - `e5b082a61795a0d4d7bf53149c0a2e1500483f33` — convert duplicate-count, close-peer and wrong-recipient test calls to a single object argument.
- Fetched the updated file back from the branch and verified blob `f02395db7d0f0ecb1ef6b5e2d863eb186a824bec`. PR #472 now points to this head, remains draft/open/unmerged. At first refresh, GitHub had not yet published checks for the new head; do not count validation as passed.
- Public discovery workflow [52825824215](https://github.com/alejandrofrigo/IAO/actions/runs/52825824215) succeeded. Its job executed public DHT contact, authenticated-dial candidate selection, discovery evidence manifest validation, and uploaded artifacts:
  - public discovery manifest [18271162690](https://github.com/alejandrofrigo/IAO/actions/runs/52825824215/artifacts/18271162690), SHA-256 `9ba56c605c1a47e7503d7f3008462028f6ff4ab407b3d0c959017297c4050a85`;
  - signed replication cycle [18272285644](https://github.com/alejandrofrigo/IAO/actions/runs/52825824215/artifacts/18272285644), SHA-256 `00b94e837bfbb9a65461361ef3a613b4a67f4a4992581ee36914b8c1d1ee6b12`;
  - sovereign continuous cycle [18270903325](https://github.com/alejandrofrigo/IAO/actions/runs/52825824215/artifacts/18270903325), SHA-256 `19a42bc3fb84796ec3a2313a5aec6a13c104ac3f5c6dd00ea00b6a15e86581e9`.
- Workflow success proves the scheduled discovery procedure and evidence packaging ran, not that a durable global IAOGPT mesh or remote replica exists. The hosted runner was ephemeral. Next inspect manifest contents and distinguish DHT reachable peers, authenticated peers, and IAOGPT-admitted peers.
- The next functional work after browser E2E validation is to improve actual peer-independent network bootstrap and discovery semantics, not to expand accreditation tests. No general two-operator gate.


## Genesis Mesh urgent operational reconciliation — 2026-12-30T19:46Z

- Re-read the live continuity file and reconciled PR #472 at exact head `e5b082a61795a0d4d7bf53149c0a2e1500483f33`. PR #472 remains draft/open/unmerged, based directly on main `484aaee3b343cd963682174ae67ed6c23c57ada8`.
- Exact-head workflows now show concrete progress:
  - Browser federation A/B run [52826112619](https://github.com/alejandrofrigo/IAO/actions/runs/52826112619) completed successfully; job log ends `IAOGPT_BROWSER_AB_E2E_PASS`; evidence artifact [18271198582](https://github.com/alejandrofrigo/IAO/actions/runs/52826112619/artifacts/18271198582), ZIP SHA-256 `e9dddfe2823612e91fa9722f1b7c7120db19947214f595d8000e4ad33853db30`. This is an ephemeral isolated browser A/B test, not persistent global operation.
  - Native P2P/Tor run [52826112731](https://github.com/alejandrofrigo/IAO/actions/runs/52826112731): Tor/Python job passed; P2P federation job passed all six targeted test modules (68 tests passed) and compiled `tools/iao_libp2p_federation_node.py`; Rust edge daemon job still building the standalone Linux node and packaging artifact.
  - Public discovery run [52826112675](https://github.com/alejandrofrigo/IAO/actions/runs/52826112675) completed successfully on this exact head. Artifacts: public discovery [18270993475](https://github.com/alejandrofrigo/IAO/actions/runs/52826112675/artifacts/18270993475), signed replication cycle [18271976314](https://github.com/alejandrofrigo/IAO/actions/runs/52826112675/artifacts/18271976314), continuous cycle [18270029898](https://github.com/alejandrofrigo/IAO/actions/runs/52826112675/artifacts/18270029898). Artifact existence is not proof of admitted peers or durable remote replication; inspect manifest contents before making stage claims.
  - IAO CI Python 3.12/3.13 complete suites still in progress; container qualification and GitHub Execution Node also in progress. Quality gate, mobile browser integration, self-review, portable peer package, persistent-worker contract, native transport interoperability, and public discovery workflows completed successfully.
- PR #471 remains draft and stacked on PR #470; no merge or product write was made. No mainline commit or active workflow was altered.
- No persistent Genesis Mesh runtime was started by these CI workflows. The remaining real-world prerequisite is a runtime process kept alive on a participant-controlled device/environment; hosted GitHub runners are temporary and cannot be represented as that runtime. Do not silently enroll a host, spend money, or claim production.

### Next exact action

Refresh the remaining exact-head PR #472 checks and inspect the native Linux server-node artifact and public discovery manifest. If all required checks pass, assess merge readiness without merging a draft or bypassing protection. In parallel, prepare a user-controlled, no-cost Genesis Solo launch path that can be started on a participant device with explicit local consent; do not claim global federation until an actual runtime is observed.


## Genesis Mesh execution refresh — 2026-12-30T19:54Z

- Reconciled PR #472 exact head `e5b082a61795a0d4d7bf53149c0a2e1500483f33`; remains draft/open/unmerged, based on main `484aaee3b343cd963682174ae67ed6c23c57ada8`. No product branch writes, merges, workflow cancellations, or paid infrastructure actions in this refresh.
- Exact-head check refresh: 14 workflows completed successfully; the only remaining workflow is peer distribution publish [52826112536](https://github.com/alejandrofrigo/IAO/actions/runs/52826112536), with Windows native peer build still in progress. Its package-contract test passed; Termux publishing was skipped by workflow condition. Do not count Windows package as available until its build/upload completes.
- GitHub Execution Node [52826112695](https://github.com/alejandrofrigo/IAO/actions/runs/52826112695) completed. Artifact [18271308791](https://github.com/alejandrofrigo/IAO/actions/runs/52826112695/artifacts/18271308791), digest `sha256:2661cb291a0715141b837dfb0bc82673a37270cfbba51ed317dd8911fd76a318`. Its report records successful unit/security tests, local runtime recovery and API/worker image builds, but explicitly states the runner is ephemeral, exposes no persistent inbound API, creates no onion service, and admits no external peer. Backup/restore evidence used SQLite dev backend; PostgreSQL backup/restore was not tested.
- Inspected public discovery artifact [18270993475](https://github.com/alejandrofrigo/IAO/actions/runs/52826112675/artifacts/18270993475): `BOOTSTRAP_UNAVAILABLE`, `bootstrap_mode=NO_PEER_PATH`, zero routing peers, zero authenticated connections, zero admitted peers, zero persisted peers, no relay candidates, no connection attempts. This is an honest no-peer observation, not a live federation.
- Inspected sovereign cycle artifact [18270029898](https://github.com/alejandrofrigo/IAO/actions/runs/52826112675/artifacts/18270029898): network execution `SKIPPED_EPHEMERAL_RUNTIME`, no admitted peers, no encrypted probe receipts, no durable remote replication, no source-loss recovery. Self-improvement proposal remains quarantined pending federation quorum.
- Browser A/B [52826112619](https://github.com/alejandrofrigo/IAO/actions/runs/52826112619), native P2P/Tor [52826112731](https://github.com/alejandrofrigo/IAO/actions/runs/52826112731), Termux qualification [52826112544](https://github.com/alejandrofrigo/IAO/actions/runs/52826112544), native transport interoperability [52826112654](https://github.com/alejandrofrigo/IAO/actions/runs/52826112654), mobile integration [52826112679](https://github.com/alejandrofrigo/IAO/actions/runs/52826112679), and CI [52826112557](https://github.com/alejandrofrigo/IAO/actions/runs/52826112557) passed on the exact head.
- Next functional priority: resolve the first-contact discovery dead end without adding a mandatory central directory or bundled trust anchor. Preserve Genesis Solo with zero peers; implement/test operator-shareable, replaceable first-contact exchange and a clear local launch path. Never convert bootstrap availability into membership or consent. Keep PR #472 draft until all checks and review gates are satisfied; do not treat CI runner as persistent node.


## Genesis Mesh operator-supplied first-contact launcher — 2026-12-30T20:0xZ

- Reconciled PR #472 live: open/draft/unmerged, head `49f68131a3125d3bb5af11b3344e1f32648dffc7`, base main `484aaee3b343cd963682174ae67ed6c23c57ada8`.
- Added optional repeatable `--bootstrap-peer MULTIADDR` to `tools/iao_peer_runtime.py`. It validates and serializes up to eight operator-supplied libp2p routes into `IAO_LIBP2P_BOOTSTRAP_PEERS`; no address, PeerID, trust anchor, relay or directory is bundled.
- Added `configure_bootstrap_peers` contract and tests for empty/optional configuration, malformed-route rejection, serialization, and CLI discoverability. Empty input leaves bootstrap unset. Route configuration is only a first-contact hint: it does not establish reachability, authenticate a peer, grant membership, consent, or capabilities.
- Live GitHub read-back confirms source blob `8c6deecbf422c366c8487a5518c513b754b60674` and test blob `0fcd28e4c76cad3f6f8b85ca4db049e7b03a543f`.
- Before this change, all 30 checks on prior head `e5b082a61795a0d4d7bf53149c0a2e1500483f33` had settled: 25 success, 5 skipped, zero failures. The Windows peer build completed successfully; its publish job was skipped. The new head has not yet exposed workflow runs at this refresh; do not count the new code as validated until fresh checks settle.
- No merge, deployment, paid infrastructure, workflow cancellation, or mainline write. PR #472 remains draft. Public discovery evidence remains `BOOTSTRAP_UNAVAILABLE` with zero authenticated/admitted/persisted peers. No global federation, remote durable replication, or source-loss recovery is accredited.
- Next: wait for exact-head validation on `49f68131a3125d3bb5af11b3344e1f32648dffc7`; fix any concrete failures, then advance from optional first-contact routes to actual inbound listener/reachability and authenticated DHT exchange without a mandatory central directory.


## Genesis Mesh explicit-consent launcher — PR #473

- Continued without modifying PR #472 while its exact-head workflows were active. Created stacked draft PR [#473](https://github.com/alejandrofrigo/IAO/pull/473), based on PR #472 branch `feat/genesis-solo-zero-peer-20261230`.
- PR #473 head: `0965d6ff2f00f9e6ae82ebd6ea4d2b1e0e87e6bb`; launcher blob `3012ed4d21a021ff21e94e54bcc39ecabde10856`; test blob `8227980b0538863e530ca4e2e4611cda65a29a3d`.
- Reworked `tools/start_iaogpt_mesh.py`: no implicit local federation consent; `--genesis-only` initializes offline; network daemon requires explicit `--consent`; accepts repeatable operator-provided `--bootstrap-peer MULTIADDR`; replication, memory sync and shard storage remain separately gated. The launcher configures the daemon environment and starts the actual persistent libp2p daemon on the machine where invoked.
- Added tests confirming no default consent and preservation of explicit local BASIC consent.
- PR #473 is open/draft and currently mergeable; its workflows: CI, quality gate, mobile browser integration, persistent worker and container qualification started; mobile browser integration was in progress at last refresh. Do not count checks as passed until exact-head workflows settle.
- PR #472 remains open/draft, head `49f68131a3125d3bb5af11b3344e1f32648dffc7`. At last refresh: Termux, public discovery, browser A-B, mobile integration, native transport, native P2P/Tor, Pages, self-review, portable package, quality gate, persistent-worker checks passed; CI, container qualification and GitHub Execution Node were still active; distribution publish pending.
- The prior public discovery artifact remains `BOOTSTRAP_UNAVAILABLE` with zero authenticated/admitted/persisted peers. PR #473 improves the operator launch path; it does not prove a reachable remote peer. No persistent operator-owned runtime was started. No merge, mainline write, paid hosting, or workflow cancellation.
- Next: let PR #472 and #473 exact-head checks settle; inspect any failures and package artifacts; merge only after required gates and the base stack are ready. Then perform actual live peer discovery/authenticated exchange on a persistent participant-controlled runtime. Do not claim global operation from CI.


## Portable peer package inspection

- Downloaded and inspected artifact `iaogpt-peer-portable` from run [52827555299](https://github.com/alejandrofrigo/IAO/actions/runs/52827555299), artifact [18271084376](https://github.com/alejandrofrigo/IAO/actions/runs/52827555299/artifacts/18271084376), digest `sha256:c434c8f48cf01e30af55006b6863ccc537dbbd2b71675048e8b606cd84feb284`.
- The workflow uses `git archive` to package the repository source (with `tools/install_peer.sh`, `tools/install_peer.ps1`, docs, and code), not a standalone native binary. Installer creates a local Python venv, installs the P2P extra, runs preflight, then prompts before starting. The install path currently does not collect optional first-contact multiaddrs; the new runtime CLI can accept them, and PR #473 provides the more complete direct launcher.
- The archive's network-connectivity/online-bootstrap JSON files are historical dated snapshots, not current reachability evidence. Do not use them to claim a live mesh.
- Exact-head checks as last refreshed: PR #472 had 12/16 workflows completed, all completed checks successful; CI, container build, GitHub Execution Node and peer distribution still active. PR #473 had 2/5 completed successfully (mobile browser integration and persistent worker), with CI, quality gate and container qualification active. No failures observed at that refresh.
- The first-contact launcher PR does not remove the need for a persistent, participant-controlled runtime. The user is currently chatting from an Android browser; this chat has no authority to install software or start a persistent process on that device. Do not imply otherwise.


## Fresh exact-head public discovery evidence — PR #472

- Inspected public discovery artifact [18273160703](https://github.com/alejandrofrigo/IAO/actions/runs/52827555499/artifacts/18273160703) from run [52827555499](https://github.com/alejandrofrigo/IAO/actions/runs/52827555499), observed `2026-12-30T19:53:17Z`.
- Result remains `BOOTSTRAP_UNAVAILABLE` / `NO_PEER_PATH`: no bootstrap attempt, zero routing peers, zero authenticated unique peers, zero connection probes, zero admitted peers, zero persisted new peers, zero relay candidates/reservations. NAT traversal services started (3/3), but AutoNAT is unknown and relay discovery has no candidates.
- Manifest binds report SHA-256 `98cfcaa13f45f1243daec8baafd1329cbeabba9315a05799679a6ee3fa24e6a9` to workflow run `52827555499` and merge ref commit `bd76b99d8ca12dbe79804854dd4b18344c891029`.
- This proves the discovery path currently has no route into the public network in the tested environment. It does not prove that the peer daemon cannot connect when given a valid, reachable operator-supplied multiaddr.


## Genesis Mesh validation correction — 2026-12-31T00:17Z

### Live reconciliation

- `main` remains `484aaee3b343cd963682174ae67ed6c23c57ada8`; no mainline writes or merges were made.
- PR [#472](https://github.com/alejandrofrigo/IAO/pull/472) remains open/draft/unmerged at exact head `49f68131a3125d3bb5af11b3344e1f32648dffc7`. Its 16 pull-request workflow runs on that exact head have all completed successfully, including CI, quality, container, browser/mobile, native transport, Termux, public discovery, package, and GitHub execution-node checks. The public-discovery artifact remains `BOOTSTRAP_UNAVAILABLE` with zero authenticated/admitted/persisted peers; successful CI is not mesh operation.
- PR [#473](https://github.com/alejandrofrigo/IAO/pull/473) remains open/draft/unmerged, stacked on #472. Its prior exact-head validation at `0965d6ff2f00f9e6ae82ebd6ea4d2b1e0e87e6bb` failed CI and container tests because two legacy tests still asserted implicit local federation consent. The failure was a stale test contract, not a reason to reintroduce implicit consent. The logs also reported repository-wide legacy Ruff debt in a continue-on-error reporting step; it was not the pytest job's failure cause.
- Corrected `tests/test_autonomous_mesh_bootstrap.py` and `tests/test_peer_runtime_contract.py` on the PR #473 branch. New exact head is `49c14b8788c26a2a3b79f7d20b774815a758fa16`; changed test blob SHAs: `8cad95e333d97f48b8192e6b0a85877f01cce17f` and `3af09c739cd58d1979fb243f5899238dcf50deeb`. The tests now assert default-deny consent and explicit `--consent` for network startup. GitHub has started 12 check runs for this exact head; two contract checks succeeded and the remaining ten were in progress at the last refresh.
- Code inspection confirmed `tools/start_iaogpt_mesh.py` passes operator-supplied `--bootstrap-peer` routes through `configure_bootstrap_peers`; `tools/iao_libp2p_federation_node.py` reads `IAO_LIBP2P_BOOTSTRAP_PEERS`, validates them, and dials them when no persisted independent peer reconnects. The route is optional and does not imply trust, membership, or consent.
- No actual persistent participant runtime was started. No public peer connection, remote application exchange, durable remote replica, or source-loss recovery is currently proven. The chat session cannot install or start a persistent process on the user's Android device.

### Next exact action

Refresh all 12 check runs for PR #473 exact head `49c14b8788c26a2a3b79f7d20b774815a758fa16`. Inspect concrete failures if any; do not merge #473 until all required checks pass and PR #472 base is integrated. Then continue toward a live first-contact exchange using an operator-consented persistent participant runtime; do not claim global operation from GitHub-hosted ephemeral runners.


### Follow-up syntax correction — 2026-12-31T00:18Z

- The first test-contract correction exposed a syntax typo in the rewritten test function name (`auto-offering` used a hyphen). GitHub logs pinpointed it during `compileall` and pytest collection; no product runtime code was implicated.
- Corrected the function name to valid Python on PR #473. Exact new head: `8e5d553c2160066ffe16d3db174b449bca8908d5`; test file blob: `bf8c7e5e1d6c19d09a3966804428b5c40a32436f`.
- Three exact-head checks were queued at the first refresh (mobile Chromium, validation, contract); prior attempts on earlier heads remain historical and are not evidence for this head.
- Next: wait for exact-head checks to settle; inspect any failed job logs before another change. No merge or deployment.


## Genesis Solo integrated; launcher retargeted — 2026-12-31T00:19Z

- PR [#472](https://github.com/alejandrofrigo/IAO/pull/472) was marked ready after all 16 exact-head workflows succeeded and was squash-merged. Merge commit: `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`. This integrates local Genesis Solo and optional operator-provided first-contact route support; it does not make the global mesh live.
- Retargeted PR [#473](https://github.com/alejandrofrigo/IAO/pull/473) from the now-merged PR #472 branch to `main`; base SHA is now `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`. It remains draft and unmerged. Exact head remains `8e5d553c2160066ffe16d3db174b449bca8908d5`.
- Fresh validation was triggered by retargeting. At the last refresh, Python 3.12/3.13, container/API contract and quality validation were in progress; mobile Chromium and contract checks succeeded. Do not merge until every required check on the final base/head combination passes.
- Global operation remains unproven: the last public discovery evidence had zero authenticated peers; no persistent remote peer, signed application exchange, durable remote replication or source-loss recovery has been demonstrated.
- Next: refresh PR #473 exact-head checks on base `main`; diagnose any concrete failure, then integrate only when all required checks pass. After code integration, a persistent participant-controlled runtime and a reachable first-contact route are still needed for live-network proof.


## Browser peer-to-peer protocol evidence inspection — 2026-12-31T00:20Z

- Inspected artifact [18271493302](https://github.com/alejandrofrigo/IAO/actions/runs/52827555397/artifacts/18271493302), from run [52827555397](https://github.com/alejandrofrigo/IAO/actions/runs/52827555397), digest `sha256:67076bee485a595774d93831b1d242e1fcb1653005c9fa12a324bce356bad0cb`.
- The evidence reports distinct browser peer IDs, mutually verified Ed25519 handshakes and BASIC consent, signed message delivery, reconnect, and replay-deduplicated delivery. The relay-free subtest additionally exchanges peer cards and signed offer/answer out of band, then verifies a signed handshake and message with `relayCount=0`.
- Inspected workflow `.github/workflows/browser-federation-e2e.yml` and `tests/browser-federation-e2e.mjs`: both peers are Playwright browser contexts in one GitHub-hosted Ubuntu job; the signaling servers are ephemeral localhost processes. This is valid browser protocol E2E evidence, including a relay-free manual pairing path, but not two independent machines, persistent peer operation, public Internet reachability, durable replication, or source-loss recovery.
- Next: finish PR #473 validation on the merged-main base and inspect post-merge main workflows. Continue toward participant-run persistent nodes only with explicit operator consent; do not promote this browser test into production accreditation.


## Post-merge mainline evidence — 2026-12-31T00:21Z

- `main` is now at merge commit `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`. Post-merge workflow [52869316390](https://github.com/alejandrofrigo/IAO/actions/runs/52869316390) completed public P2P discovery and produced artifact [18288279895](https://github.com/alejandrofrigo/IAO/actions/runs/52869316390/artifacts/18288279895), digest `sha256:94ae96b35984480aad8a8bfe2485fd7d216ab965f329393d40f1413d6c6b8b2d`. The report observed at `2026-12-31T00:19:47Z` is still `BOOTSTRAP_UNAVAILABLE` / `NO_PEER_PATH`: bootstrap not attempted, zero routing peers, zero authenticated connections, zero probes, zero admitted peers, zero persisted new peers, no relay candidates/reservations, AutoNAT unknown.
- Same workflow's sovereign-cycle artifact [18290171068](https://github.com/alejandrofrigo/IAO/actions/runs/52869316390/artifacts/18290171068) explicitly reports `SKIPPED_EPHEMERAL_RUNTIME`, zero attempts/admissions/receipts, no durable replication, and no source-loss recovery. It also records `global_mesh_claim=false` and `remote_code_executed=false`.
- Signed replication test artifact [18289592437](https://github.com/alejandrofrigo/IAO/actions/runs/52869316390/artifacts/18289592437) contains JUnit XML with 57 tests, 0 failures, 0 errors, 0 skipped. These are automated protocol/storage tests, not remote production receipts.
- Post-merge mainline CI, quality, native runtime, container, onion deployment, distribution and Pages workflows were still in progress/queued at the last refresh; do not claim they passed yet.
- PR #473 exact head `8e5d553c2160066ffe16d3db174b449bca8908d5` is based on merged main. Its final-base checks are still in progress; validate runs and mobile/contract checks passed, while Python and API/container jobs were still running. Earlier failed runs on preceding commits were traced to test syntax/contract defects and are not final-head results.
- Next: wait for PR #473 final-base checks and post-merge mainline workflows to settle; inspect failures. Public discovery has no route without an operator-supplied first-contact path, and no participant-owned persistent runtime is available from this chat. Keep the production/global-mesh claim false until actual live peer evidence exists.


## Genesis Mesh launcher validation complete — 2026-12-31T00:22Z

- PR [#473](https://github.com/alejandrofrigo/IAO/pull/473) exact head `8e5d553c2160066ffe16d3db174b449bca8908d5`, based on `main` at `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`, now has all five pull-request workflows completed successfully: CI run [52869206617](https://github.com/alejandrofrigo/IAO/actions/runs/52869206617), quality [52869206608](https://github.com/alejandrofrigo/IAO/actions/runs/52869206608), container qualification [52869206591](https://github.com/alejandrofrigo/IAO/actions/runs/52869206591), mobile integration [52869206562](https://github.com/alejandrofrigo/IAO/actions/runs/52869206562), persistent worker [52869206557](https://github.com/alejandrofrigo/IAO/actions/runs/52869206557).
- PR #473 was marked ready for review and its description updated. It remains open/unmerged. GitHub reported `mergeable=false` at the last read; do not force or bypass this state.
- The post-merge workflows from PR #472 were still active on `main` (CI, container, image publishing, distribution Windows build and persistent deployment image build). Do not merge #473 until these settle, to avoid creating duplicate/superseding mainline runs.
- The published browser chat `https://alejandrofrigo.github.io/IAO/iaogpt-gpt.html` exposes a direct pairing panel: generate peer card, create offer, accept offer, apply answer. The UI requires each browser's own first-send BASIC consent. Its own copy warns that it does not configure STUN/TURN or a signaling relay, so direct connection between private networks may fail. Pages workflow [52869316512](https://github.com/alejandrofrigo/IAO/actions/runs/52869316512) completed successfully after #472 merge.
- This UI is a potential participant-controlled first-contact path, but no real remote runtime has yet used it. Public DHT discovery still has no bootstrap route; sovereign cycle is still skipped on ephemeral runner; global mesh, remote durable replication and recovery remain unproven.
- Next: refresh mainline post-merge workflows and PR #473 mergeability. If mainline runs settle and GitHub reports mergeable with all checks green, merge #473 without bypassing protections. Then continue live peer proof only when a participant-controlled persistent runtime and explicit local consent are available.


## Clean mainline launcher PR — 2026-12-31T00:25Z

- GitHub reported PR #473 `mergeable_state=dirty` after retargeting from the pre-squash PR #472 branch to `main`; the branch still carried the old 25-commit base history. No force-push or bypass was attempted.
- Created clean branch `fix/genesis-mesh-launcher-mainline-20261231` from merged `main` SHA `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`, reapplied the explicit-consent launcher and updated its two tests. The new branch has exactly three changed files: `tools/start_iaogpt_mesh.py`, `tests/test_autonomous_mesh_bootstrap.py`, and `tests/test_peer_runtime_contract.py`.
- Opened draft PR [#474](https://github.com/alejandrofrigo/IAO/pull/474), head `ad3789616cf0c168e8e9ec4a42ed9b32441c9350`, base `main`. Ten workflows were queued/in progress at first refresh; keep draft until all required checks pass.
- Closed PR #473 as superseded by #474. Its prior all-green checks remain historical evidence for the code, but do not substitute for #474's clean-base validation.
- Next: refresh PR #474's exact-head workflows; inspect any failures. Keep mainline workflow concurrency intact and do not merge while the post-merge #472 mainline runs remain active. The live-network blockers from the prior sections remain unchanged.


## Post-merge deployment gate result — 2026-12-31T00:26Z

- All 12 post-merge workflows for main commit `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36` completed successfully, including CI, quality, container qualification, native P2P/Tor, Termux qualification, portable package, peer distribution, and Pages.
- The persistent deployment workflow [52869316436](https://github.com/alejandrofrigo/IAO/actions/runs/52869316436) built/published OCI images successfully, but its deployment job explicitly recorded `BLOCKED_PERSISTENT_PEER_HOST_NOT_CONFIGURED`: `DEPLOY_HOST`, `DEPLOY_USER`, `DEPLOY_KEY`, `DEPLOY_KNOWN_HOSTS`, and `STATE_VOLUME` were empty. The workflow did not deploy a persistent node; the job's green conclusion reflects the expected blocked-with-evidence path, not production operation.
- Peer distribution [52869316457](https://github.com/alejandrofrigo/IAO/actions/runs/52869316457) completed successfully and published release `peer-e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36` with portable source, Termux installer, Windows installer, Windows executable and SHA-256 files. Release: https://github.com/alejandrofrigo/IAO/releases/tag/peer-e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36. These are install/distribution assets, not a running peer.
- Some push-event workflows on the new launcher branch were cancelled by GitHub concurrency after sequential branch file updates; these were not main-branch runs. Avoid further writes to that branch while PR #474 checks are active.
- Next: refresh PR #474 exact-head workflows. Keep draft until all pass. Do not attempt deployment without an explicitly configured, participant-controlled persistent host and operator authorization.


## Resume update — 2026-12-31 (live inspection and Genesis launcher correction)

### Live PR #474 — Genesis first-contact launcher
- PR #474 remains draft/open, based on `main` at `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`: https://github.com/alejandrofrigo/IAO/pull/474
- Initial head `ad3789616cf0c168e8e9ec4a42ed9b32441c9350` passed 10 workflow runs. Python 3.12/3.13 complete suites, quality gate, mobile integration, persistent-worker contract, API/worker identity tests and container builds passed.
- Important scope: persistent deployment controller validation passed, but OCI publication and resilient deployment jobs were SKIPPED; the ephemeral execution-node workflow passed its test/evidence steps but is not persistent production.
- Inspection found a concrete launcher defect: `tools/start_iaogpt_mesh.py` called `importlib.import_module` without importing `importlib`. Corrected by adding the missing import and a regression test in `tests/test_autonomous_mesh_bootstrap.py`.
- Correction commits: launcher `d38339064f1669d7f211ee890e117086d0ebf383`; regression test / current PR head `9cbb444f255fbb90752a91c6b5f020b46b5621ec`. Both files were fetched back and verified on branch `fix/genesis-mesh-launcher-mainline-20261231`.
- Fresh validation on the corrected head is running: quality gate [52877128497](https://github.com/alejandrofrigo/IAO/actions/runs/52877128497), mobile browser [52877128127](https://github.com/alejandrofrigo/IAO/actions/runs/52877128127), IAO CI [52877128226](https://github.com/alejandrofrigo/IAO/actions/runs/52877128226), container qualification [52877128144](https://github.com/alejandrofrigo/IAO/actions/runs/52877128144). Do not merge until these exact-head checks finish successfully and branch protections permit it.

### Browser federation status
- PR #471 remains draft and stacked on #470/#469. Its latest inspected validation run [52814781563](https://github.com/alejandrofrigo/IAO/actions/runs/52814781563) passed relay-candidate probing, local model inference and same-runner Chromium A/B, but both independent cross-runner peer jobs and the independent-peer verifier failed. No cross-runner application authentication, durable replica or production mesh is established.
- Keep the browser transport investigation isolated; inspect exact peer logs and verifier output before proposing another protocol change. Do not promote Nostr identity proof or relay reservation into libp2p application authentication or federation admission.

### Current next action
Refresh the four corrected-head runs for PR #474. If any fail, inspect failed job logs and fix the specific cause on the same isolated branch, then rerun relevant checks. If all pass, inspect the full PR diff and branch protection state before considering the draft ready; do not merge a draft or bypass required review/protection. In parallel only where it does not disrupt active workflows, continue diagnosing PR #471's independent cross-runner relay failure. Keep all mainline cycles intact and preserve the distinction between CI qualification, ephemeral test peers, persistent nodes and actual global federation.


## Deployment-focused reconciliation — 2026-12-30

### User's immediate objective
The user explicitly requests deployment now of IAOGPT Genesis Mesh as a 100% digital, 100% decentralized federation. Measure progress against a live federated network, not code volume, Genesis Solo, or CI success.

### Live GitHub state checked
- Latest repository main commit returned by GitHub: `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36` (`Add Genesis Solo zero-peer initialization`).
- PR [#474](https://github.com/alejandrofrigo/IAO/pull/474) remains open/draft, head `9cbb444f255fbb90752a91c6b5f020b46b5621ec`, based on main. Its exact-head workflow runs reported success for CI, quality, mobile browser integration, container qualification, persistent worker contract, portable peer package, Pages, self-review, GitHub execution node, and persistent onion deployment. These are validation/build/package outcomes, not an operating federation. In particular, its OCI publication and deployment jobs were skipped.
- PR [#471](https://github.com/alejandrofrigo/IAO/pull/471) remains open/draft and stacked on #470. Exact-head run [52814781563](https://github.com/alejandrofrigo/IAO/actions/runs/52814781563) failed both independent cross-runner peer jobs and the verifier; mobile and quality checks passed, while CI/container checks failed. Do not merge this transport chain or claim cross-runner federation.
- Mainline persistent deployment run [52869316436](https://github.com/alejandrofrigo/IAO/actions/runs/52869316436) successfully validated topology and published four OCI images, but the resilient deployment job recorded the missing persistent host path: configuration validation, host authentication and actual deployment were skipped; it only recorded the absent persistent peer host. No process was launched.
- The GitHub Execution Node and browser A/B test environments are ephemeral. They are not persistent sovereign peers.
- Existing Genesis Solo and first-contact launcher code can initialize a local identity and accept optional operator-supplied first-contact multiaddrs, but no participant-controlled persistent runtime has been started from this chat.

### Correction: do not make user-supplied server/device a deployment prerequisite
The prior note incorrectly framed an operator-owned always-on host as the required next step and asked the user to supply one. This contradicts the agreed Genesis Mesh architecture and must not be repeated. Genesis Mesh must support a browser-first, participant-operated peer mode: peers exist while participating clients are online; they discover and connect through replaceable decentralized discovery/signaling and direct P2P transports; no single user's PC, Android, server, GitHub runner, relay, directory, or hosted control plane is indispensable. A browser tab's availability is bounded by the client/device lifecycle, so do not falsely call it 24/7 persistence; instead implement peer rejoin, replicated state recovery and opportunistic participation across available clients.

### Current actionable mainline candidate
- PR [#445](https://github.com/alejandrofrigo/IAO/pull/445), head `1e4cd7883341a89d636c94fac3994a7a23570f48`, is the browser-first route on main: Nostr used only as replaceable discovery/signaling; application payloads and membership use authenticated WebRTC DataChannels or libp2p streams; Circuit Relay v2 and DCUtR are fallbacks, not authorities. It remains draft.
- Exact-head run [52566648367](https://github.com/alejandrofrigo/IAO/actions/runs/52566648367) failed both independent browser peer jobs and the verifier; [52566648403](https://github.com/alejandrofrigo/IAO/actions/runs/52566648403) failed mobile Chromium identity flow. The remaining CI/build/quality/replica audit jobs in that PR passed. The failure is the current concrete integration target, not a reason to demand a server from the user.
- PR [#463](https://github.com/alejandrofrigo/IAO/pull/463) proposes decentralized-only invariants, but its exact-head run [52627006477](https://github.com/alejandrofrigo/IAO/actions/runs/52627006477) and numerous browser/native/release gates failed. It is not deployable and must not be merged as-is.
- The native Iroh/Mainline line (#453-#457) has useful discovery and replication primitives but its own notes identify unresolved public reachability, identity binding and cross-machine admission; it is not a substitute for fixing the browser-first peer path.

### Next exact action
Work directly on the browser-first federation path (#445) and its failed live A/B + mobile flows. Inspect the exact failure output/artifacts, fix the real handshake/transport or consent-state defect, and rerun those flows. The acceptance target is peers connecting from ordinary participating clients without a user-supplied always-on host, with signed bilateral admission, authenticated bidirectional application messages, opportunistic replicated state and successful rejoin/recovery. Keep discovery relays replaceable and do not let them carry application payloads or become authorities. Do not create another PR or a generic test gate instead of fixing this path. Report only verified operational behavior; do not describe ephemeral cross-runner tests as persistent global deployment.


## Browser libp2p encryption correction — 2026-12-30

### Verified live repository state
- Current main baseline confirmed by PR #474 base: `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`.
- PR [#445](https://github.com/alejandrofrigo/IAO/pull/445) is still open/draft, based on older main SHA `a856e439fb3d79d74cd4020c16524b2a0a882083`, 571 commits, and GitHub currently reports it non-mergeable. Do not merge this stacked/stale PR as-is.
- PR [#471](https://github.com/alejandrofrigo/IAO/pull/471) is open/draft, based on `debug/browser-relay-address-errors`, head `acbad6197fbd07972dc7d27a23342922aba6bb38`. Its browser libp2p entry already uses the correct `connectionEncrypters` option.

### Concrete correction committed
- Inspected PR #445 run [52566648367](https://github.com/alejandrofrigo/IAO/actions/runs/52566648367). Logs show the browser relay dial failing with `At least one protocol must be specified`.
- Root cause in `web/libp2p-browser-entry.mjs`: libp2p `3.6.2` expects `connectionEncrypters`; the code used the obsolete `connectionEncryption` key, so no Noise encrypter was configured.
- Corrected the key and added a regression assertion rejecting the obsolete option on PR #445's branch `fix/keep-app-payloads-off-nostr-relays-20261229`.
- Commits: source `b0947772822da37ea30827f43def7921580272c8`; regression test `9f431824cafb316b381af1711faab413afeb2399`.
- GitHub read-back verified source blob `9bf0dde51e949ac33b4b8e589d64ce36259b992b` contains `connectionEncrypters: [noise()]` and no `connectionEncryption:`; test blob `d26928c15f40086d5da8b9dc2e638afb4de81d1d` contains the regression test.
- Exact-head push validations triggered: quality [52880117252](https://github.com/alejandrofrigo/IAO/actions/runs/52880117252), container [52880117266](https://github.com/alejandrofrigo/IAO/actions/runs/52880117266), CI [52880117283](https://github.com/alejandrofrigo/IAO/actions/runs/52880117283), mobile [52880117246](https://github.com/alejandrofrigo/IAO/actions/runs/52880117246). Mobile Chromium identity flow passed. Quality, container and CI were still running at the last refresh.
- This exact correction is already present in PR #471's browser entry, so do not duplicate it there.

### Remaining browser transport defect
- PR #471 run [52814781563](https://github.com/alejandrofrigo/IAO/actions/runs/52814781563): relay candidate probe, local inference and same-runner Chromium A/B passed; both cross-runner peers and verifier failed.
- Peer logs confirm both browser nodes start, discover one another, establish WebRTC identity authentication, establish Circuit Relay v2 reservations, and successfully dial the remote libp2p peer. The remaining failure is the application control stream, which resets with `The stream has been reset`; no valid cross-runner application exchange is accredited.
- On PR #471 head, the registered `/iaogpt/federation/1.0.0` handler emitted no `LIBP2P_CONTROL_HANDLER_OPEN` event in either peer log. The next precise investigation is why the negotiated control stream is reset before the handler's first status event; inspect protocol registration/negotiation and stream-close error details. Do not change the already-correct encryption option or re-add positional handler arguments.
- Keep PR #445 draft/non-mergeable and PR #471 draft. No production federation, durable remote replica, or source-loss recovery is proven.

### Next action
Inspect the exact libp2p v3.6.2 incoming control-stream lifecycle on PR #471, add the smallest targeted regression/E2E correction for the missing handler invocation or stream reset, and rerun the existing cross-runner browser test. Preserve mainline cycles and keep all discovery/signaling services replaceable.


### Exact-head validation refresh — 2026-12-30
- Quality gate [52880117252](https://github.com/alejandrofrigo/IAO/actions/runs/52880117252): success.
- Mobile Chromium identity flow [52880117246](https://github.com/alejandrofrigo/IAO/actions/runs/52880117246): success.
- Python CI [52880117283](https://github.com/alejandrofrigo/IAO/actions/runs/52880117283): still in progress at refresh.
- Container/API qualification [52880117266](https://github.com/alejandrofrigo/IAO/actions/runs/52880117266): both jobs still in progress at refresh.
- These passes validate the regression guard and mobile identity flow; they do not prove that the browser P2P application stream now works. Refresh the same runs before reporting final validation.


## Scheduled continuation — 2026-12-31T07:39Z

### Live reconciliation
- Live main HEAD remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36` (Genesis Solo zero-peer initialization). No mainline write was made in this run.
- PR #474 remains open/draft at `9cbb444f255fbb90752a91c6b5f020b46b5621ec`. Exact-head CI, quality gate, mobile browser and container qualification runs all completed successfully: [52877128226](https://github.com/alejandrofrigo/IAO/actions/runs/52877128226), [52877128497](https://github.com/alejandrofrigo/IAO/actions/runs/52877128497), [52877128127](https://github.com/alejandrofrigo/IAO/actions/runs/52877128127), [52877128144](https://github.com/alejandrofrigo/IAO/actions/runs/52877128144). This validates the launcher changes, not persistent runtime or global mesh. No merge performed.
- PR #471 remains open/draft at `acbad6197fbd07972dc7d27a23342922aba6bb38`. Its cross-runner run [52814781563](https://github.com/alejandrofrigo/IAO/actions/runs/52814781563) had relay probe, local inference and same-runner Chromium A/B pass, but both independent peer jobs failed. Both peers logged `LIBP2P_RELAY_DIALED` followed by `PEER_MESSAGE_REJECTED: The stream has been reset`; neither log contains `LIBP2P_CONTROL_HANDLER_OPEN` although both show `LIBP2P_CONTROL_HANDLER_REGISTERED`. The run therefore proves neither libp2p application authentication nor cross-runner federation.

### New diagnostic PR
- Created draft PR #475: https://github.com/alejandrofrigo/IAO/pull/475, branch `debug/libp2p-handler-invocation-20261231`, based on PR #471 head.
- Commits: `b5a640d71da48fc76eca66cf01f88e2edc60bf4b` (runtime handler context and negotiated stream diagnostics) and `b2fd7e507fa3b617316ca51a38a738f940aebad3` (regression contract).
- Paths: `web/hostless-federation.js`; `tests/test_browser_libp2p_webtransport_contract.py`.
- Change is diagnostic only: it records handler invocation/context keys before dereferencing stream/connection and records negotiated stream protocol/direction/read state after `dialProtocol`. Invalid handler context fails closed. No transport fallback, membership, capability or deployment changes.
- Exact-head validation has started: mobile [52924843631](https://github.com/alejandrofrigo/IAO/actions/runs/52924843631) in progress; quality [52924843626](https://github.com/alejandrofrigo/IAO/actions/runs/52924843626), CI [52924843616](https://github.com/alejandrofrigo/IAO/actions/runs/52924843616), and container [52924843596](https://github.com/alejandrofrigo/IAO/actions/runs/52924843596) queued at refresh. No results claimed yet.

### Runtime and architecture status
- Genesis Solo remains the no-peer local origin; no bootstrap peer is bundled and network capability scopes remain explicit opt-ins.
- Browser P2P failure remains the concrete integration blocker. No independent durable peer, remote replica, or source-loss recovery is accredited.
- Persistent 24/7 execution is not demonstrated. GitHub-hosted jobs are ephemeral; Docker restart policy/healthcheck support can help on a participant-authorized machine but cannot supply or prove such a machine. Do not treat a user-owned always-on host as a mandatory Genesis Mesh architecture dependency; participant-operated peers may be opportunistic, with their own lifecycle and recovery.

### Next exact action
Refresh PR #475 exact-head runs. If any fail, inspect failed job logs and fix only the observed cause. Then rerun the existing independent browser peer test on the corrected head. The decisive diagnostic is whether `LIBP2P_CONTROL_HANDLER_INVOKED` appears and what context keys are passed; distinguish handler context/API mismatch from stream negotiation/relay reset. Keep all PRs draft and main unchanged. Do not claim federation, durable replication or production until signed bilateral application exchange and recovery are demonstrated.


## Continuity reaffirmation and live reconciliation — 2026-12-31

### Permanent architecture invariant reaffirmed by the user
- IAOGPT Genesis Mesh is to be exclusively 100% digital and 100% decentralized from its beginning and origin, permanently.
- No centralized platform, vendor, host, server, relay, coordinator, directory, cloud, CI runner, or provider may become an indispensable IAOGPT component or authority. External tools and discovery/signaling paths must remain replaceable and non-authoritative.
- Keep Genesis Solo as the peer-independent local origin. Continue federation work from that base: peer discovery, authenticated transport, canonical identity binding, explicit bilateral consent, signed application exchange, durable replication, and recovery.
- Do not turn independent-operator accreditation into a general development prerequisite; it is an evidence stage only when a claim of communication between independent operators is being made.
- Preserve consent boundaries: launching a node must not infer local or remote consent, and replication/storage capabilities require their own explicit permissions.
- Preserve all active mainline cycles; do not merge drafts or represent CI, discovery, relay reservations, packages, or ephemeral runners as a live global federation.

### Live repository reconciliation
- Repository: https://github.com/alejandrofrigo/IAO
- Live `main` HEAD remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`, commit https://github.com/alejandrofrigo/IAO/commit/e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36. The branch commit metadata reports a valid GitHub signature. No mainline write was made during this reconciliation.
- The previous checkpoint sections are preserved as history. The checkpoint file was fetched from `ops/iaogpt-continuity` before this update (blob SHA `ae38ea6e87296e0eb9d05a99f24442ecb9597208`).
- PR #474 remains open/draft at head `9cbb444f255fbb90752a91c6b5f020b46b5621ec`, adding explicit local consent to the Genesis first-contact launcher. Its previously inspected exact-head CI, quality, mobile browser and container runs passed; this validates the launcher and consent behavior, not a live persistent federation. Do not merge while it remains draft.
- PR #475 remains open/draft at head `b2fd7e507fa3b617316ca51a38a738f940aebad3`, a diagnostic branch based on the browser libp2p stream investigation. Exact-head runs:
  - Browser federation A/B E2E [52924853932](https://github.com/alejandrofrigo/IAO/actions/runs/52924853932): failure.
  - Mobile browser integration [52924853989](https://github.com/alejandrofrigo/IAO/actions/runs/52924853989): failure.
  - Python CI [52924853893](https://github.com/alejandrofrigo/IAO/actions/runs/52924853893): failure.
  - Container qualification [52924853807](https://github.com/alejandrofrigo/IAO/actions/runs/52924853807): failure.
  - Quality gate [52924853912](https://github.com/alejandrofrigo/IAO/actions/runs/52924853912): success.
  - Persistent worker contract [52924853878](https://github.com/alejandrofrigo/IAO/actions/runs/52924853878): success.
- Scheduled main workflows checked during reconciliation include public chat availability [52949686525](https://github.com/alejandrofrigo/IAO/actions/runs/52949686525) and public P2P discovery evidence [52938791235](https://github.com/alejandrofrigo/IAO/actions/runs/52938791235), both completed successfully. These results do not prove authenticated application exchange, federation admission, durable remote replication, or recovery.
- Existing diagnostic conclusion remains: browser peers can reach discovery/transport stages, but the libp2p application control stream reset prevents verified cross-runner application exchange. No durable independent remote replica or source-loss recovery is accredited.

### First unfinished action
Inspect the failed jobs and logs for PR #475 at its exact head, starting with browser federation A/B and the two peer-side diagnostics. Determine the concrete reason the control stream does not reach/complete the registered handler, and separately identify the causes of CI/container/mobile failures. Apply only evidence-backed fixes on the isolated browser transport branch, rerun exact-head validation and the existing cross-runner peer test. Keep all drafts unmerged and preserve main workflows. Once authenticated signed application exchange passes, continue to independently verify persistence across restart, replication receipts, and recovery after source loss. Do not promote discovery or transport authentication into federation membership.


## Resume investigation — 2026-12-31 (PR #475 exact failure causes)

### Fresh evidence from exact-head PR #475 run 52924853932
- Browser A/B on one runner passed: job 163853394803, log reports `IAOGPT_BROWSER_AB_E2E_PASS`. This is same-runner browser test evidence only.
- The public relay candidate probe failed before network dialing: job 163853394896, error `BROWSER_LIBP2P_BOOTSTRAP_EXPIRED_OR_UNVERIFIED`.
- Inspected `web/libp2p-browser-bootstrap.json` on branch `debug/libp2p-handler-invocation-20261231`: source run `52637484872`, observed at `2026-12-29T23:33:51Z`, expiry `2026-12-30T23:33:51Z`. Its two candidate observations are stale. Do not extend expiry or relabel stale observations as fresh.
- The cross-runner verifier job 163853669101 downloaded zero peer artifacts because `independent-peer` depends on the failed relay-candidate-probe; it reported `expectedPeerSummaries:2, observedPeerSummaries:0`. This verifier failure is downstream, not an independent peer-stream diagnosis.
- Current main scheduled discovery run [52938791235](https://github.com/alejandrofrigo/IAO/actions/runs/52938791235) completed successfully as a workflow, but its job log reports `BOOTSTRAP_UNAVAILABLE`, `routing_peers_discovered:0`, `authenticated_connections:0`, `relay_candidates_known:0`, and `relay_reservations_succeeded_this_cycle:0`. Its fresh report hash is `9bd06856a2244a16f9ce75fd6cb0fc00801d24d107c5abf542271f6d1b349d61`. A green workflow here means evidence generation and contract checks ran, not successful public peer discovery.
- Therefore, the immediate blocker in this latest PR run is stale candidate input plus absence of fresh public relay candidates. The older stream-reset diagnostic remains unresolved, but this run did not reach it and cannot be cited as a fresh reproduction of the stream reset.

### Other exact-head failures inspected
- Python 3.12 and 3.13 jobs [52924853893](https://github.com/alejandrofrigo/IAO/actions/runs/52924853893): 1,749 passed, 9 skipped, 2 failed. Both are stale source-shape assertions:
  - `test_browser_libp2p_runtime_uses_native_webtransport_without_granting_membership` expects two handlers with the old inline destructuring form; diagnostic PR #475 changed the first handler to `async (handlerContext = {})` intentionally to record context before dereferencing. The second binary handler still uses destructuring.
  - `test_nostr_identity_hello_does_not_accredit_membership_without_data_channel` expects the old conditional string, but current source includes a new `LIBP2P_PEER_AUTHENTICATED` branch before the existing WebRTC/identity distinction.
  These are test-contract updates to reconcile with the current implementation, not proof that the runtime behavior itself passed.
- Container qualification [52924853807](https://github.com/alejandrofrigo/IAO/actions/runs/52924853807): Docker build passed; API contract test failed on the same two assertions above.
- Mobile browser integration [52924853989](https://github.com/alejandrofrigo/IAO/actions/runs/52924853989): four tests passed, one failed: `test_mobile_new_chat_signs_limited_basic_consent_and_starts_onboarding`. Identity and signed consent were present, but the final independent read returned no `invitation-state` record; the test also observed resource 404 console errors. This is a separate persistence/state-path issue and needs focused reproduction before editing.
- Quality gate [52924853912](https://github.com/alejandrofrigo/IAO/actions/runs/52924853912) and persistent worker contract [52924853878](https://github.com/alejandrofrigo/IAO/actions/runs/52924853878) passed.

### Next execution — do not bypass evidence freshness
1. Fix the source-shape tests to assert the diagnostic handler form and the current three-way authentication status semantics, while preserving the rule that Nostr identity alone is not application authentication.
2. Investigate the missing mobile `invitation-state` persistence with a focused test that captures IndexedDB writes and reads after the New Chat action; retain signed consent and fail-closed behavior.
3. Repair the candidate supply path: do not keep stale bootstrap peers in the browser manifest, and do not fabricate candidate freshness. The current main discovery report has no fresh public candidates. Either obtain a genuinely fresh, reachable, authenticated relay observation through a successful live discovery/probe, or decouple the cross-runner direct WebRTC application test from the optional Circuit Relay candidate probe while clearly reporting which transport was exercised. A relay must remain optional and non-authoritative.
4. Only after real peers exchange signed application messages should the stream handler diagnosis be revisited with a run that actually reaches the libp2p control handler. Then verify replicated state and recovery separately.
5. Keep PR #475 and all other drafts unmerged; preserve mainline scheduled workflows. No mainline code change or deployment claim was made during this investigation.


## Resume reconciliation — 2026-12-31 (live state refresh)

- Re-read this checkpoint from `ops/iaogpt-continuity`; the latest existing section is the PR #475 failure analysis above. The current file blob before this append was `4335cbae9007c6f417bbda0799716ab516079fae`.
- Live default branch `main` is still `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36` (commit time reported by GitHub: 2026-12-31T00:18:59Z). No new main commit was observed; no mainline code was changed in this resume.
- PR #475 is still open and draft at head `b2fd7e507fa3b617316ca51a38a738f940aebad3`; its purpose remains diagnostic instrumentation. The exact-head workflows still resolve to the previously inspected run set: browser federation [52924853932](https://github.com/alejandrofrigo/IAO/actions/runs/52924853932) failed, Python CI [52924853893](https://github.com/alejandrofrigo/IAO/actions/runs/52924853893) failed, container qualification [52924853807](https://github.com/alejandrofrigo/IAO/actions/runs/52924853807) failed, mobile browser [52924853989](https://github.com/alejandrofrigo/IAO/actions/runs/52924853989) failed, quality gate [52924853912](https://github.com/alejandrofrigo/IAO/actions/runs/52924853912) passed, and persistent worker contract [52924853878](https://github.com/alejandrofrigo/IAO/actions/runs/52924853878) passed. No newer exact-head validation run was returned.
- PR #474 remains open/draft, on branch `fix/genesis-mesh-launcher-mainline-20261231`, based on `main`. It remains unmerged.
- Latest scheduled main workflow results returned by GitHub include public chat availability [52949686525](https://github.com/alejandrofrigo/IAO/actions/runs/52949686525) success and public P2P discovery evidence [52938791235](https://github.com/alejandrofrigo/IAO/actions/runs/52938791235) success. The previously inspected discovery job details for that run still show zero routing peers, zero authenticated connections, zero relay candidates, and zero successful relay reservations. Workflow success must not be described as live P2P success.
- The test-contract file `tests/test_browser_libp2p_webtransport_contract.py` on the PR #475 branch still asserts the old exact handler shape `async ({ stream, connection }) =>` twice, while the diagnostic implementation deliberately uses `async (handlerContext = {}) =>` for the control handler to record invocation/context before accessing connection fields. The source-shape contract is therefore stale relative to the diagnostic code. The second Python failure about Nostr identity/application-authentication semantics remains to be located and corrected in its owning test file; no test edits were made in this resume.
- Re-fetched `web/iaogpt-gpt.js`: local `write()` resolves on IndexedDB transaction completion, and `consent()` writes `basic-consent` then `invitation-state`; later queued evidence writers also read/merge/write `invitation-state`. This is not enough to identify the mobile failure root cause. The missing-record issue remains open; no persistence behavior was changed.
- No PR was merged, no main workflow was modified or cancelled, and no production/global federation claim is made.

### First next action
On the isolated PR #475 branch, update the browser libp2p source-shape test to validate diagnostic handler invocation and context validation rather than require the old callback signature. Locate the Nostr identity assertion failure and revise it only to enforce the intended distinction among Nostr identity proof, libp2p transport authentication, and application/membership authentication. Then run the exact PR head CI/container contracts. Separately reproduce the mobile IndexedDB missing-record issue with transaction-level instrumentation before changing persistence. Keep stale candidate freshness guards intact; do not manufacture relay observations. Preserve draft status and all mainline scheduled workflows.


## Implementation update — 2026-12-31 (PR #475 test-contract corrections)

- Inspected the exact Python 3.12 job log for [run 52924853893](https://github.com/alejandrofrigo/IAO/actions/runs/52924853893). It confirms the two source-shape failures precisely:
  1. `tests/test_browser_libp2p_webtransport_contract.py` expected two old `async ({ stream, connection }) =>` callbacks, but the diagnostic control handler now accepts `handlerContext`, logs invocation/context, validates stream and connection, then accesses `remotePeer`. The binary handler retains object destructuring.
  2. `tests/test_federation_invitation_contract.py` expected the old two-state Nostr/WebRTC conditional. Current implementation distinguishes three cases: `LIBP2P_PEER_AUTHENTICATED` for the libp2p application handshake, `PEER_AUTHENTICATED` for an authenticated WebRTC DataChannel, and `PEER_IDENTITY_AUTHENTICATED` for identity/consent proof without a data channel.
- Applied test-only corrections on the isolated PR #475 branch `debug/libp2p-handler-invocation-20261231`:
  - `tests/test_browser_libp2p_webtransport_contract.py`: asserts diagnostic invocation and context validation precede connection access; separately checks the binary handler's object callback shape.
  - `tests/test_federation_invitation_contract.py`: asserts all three authentication states remain distinct and verifies the libp2p-authenticated peer set is recorded.
- GitHub commits created sequentially and files fetched back successfully:
  - `590f6faf1f302db315f5d2878034a116196d0e32` — browser handler diagnostic contract.
  - `25d15656e26cd9368eb43472afd056b8edbc88ea` — Nostr/libp2p authentication-state contract.
- Querying pull_request workflow runs for the new head returned no runs yet. Therefore these test corrections are committed but not yet validated by CI; do not report the two failures as fixed until Python 3.12/3.13 and container/API contract jobs pass on the new exact head.
- The mobile IndexedDB issue and stale bootstrap-candidate supply remain open. No changes were made to mobile persistence, relay freshness guards, production runtime, or `main`. PR #475 remains draft; no PR was merged.

### First next action
Refresh PR #475 checks for head `25d15656e26cd9368eb43472afd056b8edbc88ea`. If workflows have not started, inspect the PR's current check state and initiate only the existing branch validation workflow if a supported GitHub action is available. Then reproduce the mobile missing-`invitation-state` failure with transaction-level instrumentation. Keep the stale-candidate rejection intact and preserve mainline scheduled workflows.


## Resume execution — 2026-12-31 (fresh PR checks)

- Re-read this file from `ops/iaogpt-continuity`; prior blob was `e72d5d2d3a5dcc6e4e910f7335d8e8af0a374a46`. Reconciled PR #475, PR #474, and exact-head workflow runs.
- PR #475 remains open, draft, unmerged, head `25d15656e26cd9368eb43472afd056b8edbc88ea`; the PR merge ref is `09388e3b4d40c71a285dd20a5a77ce6c1225dc64`.
- New exact-head validation runs have started:
  - [IAO quality gate 52977100330](https://github.com/alejandrofrigo/IAO/actions/runs/52977100330) — still running at last poll.
  - [Container build qualification 52977100404](https://github.com/alejandrofrigo/IAO/actions/runs/52977100404) — Docker build and API contract tests still running.
  - [IAO CI 52977100382](https://github.com/alejandrofrigo/IAO/actions/runs/52977100382) — Python 3.12 and 3.13 still running; do not yet claim the previous source-shape failures are fixed.
  - [Browser federation A/B E2E 52977100384](https://github.com/alejandrofrigo/IAO/actions/runs/52977100384) — model inference passed; Chromium A/B was still running at last poll; persistent worker contract passed.
  - [Mobile browser integration 52977100366](https://github.com/alejandrofrigo/IAO/actions/runs/52977100366) — passed, including the previously failing Mobile Chromium identity flow. This is evidence for that workflow's browser identity path, not proof of durable remote federation.
- Exact log inspection of relay candidate probe job `164026944409` in browser E2E run `52977100384` confirms the same fail-closed blocker: `BROWSER_LIBP2P_BOOTSTRAP_EXPIRED_OR_UNVERIFIED` at `tests/browser-libp2p-webtransport-e2e.mjs:35`. The probe uploaded diagnostic artifact [18334743526](https://github.com/alejandrofrigo/IAO/actions/runs/52977100384/artifacts/18334743526). Since the relay probe failed, `independent-peer` was skipped and `verify-independent-peers` failed downstream. This run does not establish a fresh cross-runner libp2p handler invocation.
- PR #474 remains open/draft/unmerged at head `9cbb444f255fbb90752a91c6b5f020b46b5621ec`. Its exact-head workflows show CI Python 3.12/3.13 success, quality gate success, container/API contract success, mobile browser success, worker contract success, portable package success, self-review success, and Pages build success. The Pages deploy job was skipped; persistent onion image publication and deployment jobs were skipped. These results do not prove persistent deployment or public reachability. PR #474 remains draft.
- The latest previously inspected main public discovery run still reported zero peers/connections/candidates/reservations. No evidence yet changes that state.
- No source edits were made in this resume beyond the prior two test-contract commits already recorded. No PR merged; main and its scheduled workflows were left untouched.

### First next action
Poll the four active PR #475 runs above until terminal and inspect exact failure logs. If Python and container contracts pass, record that narrow test result only. For browser E2E, prioritize obtaining a genuinely fresh, independently verifiable relay candidate or designing a separately labelled direct-WebRTC cross-runner test that does not depend on optional relay bootstrap; never bypass the stale/unverified candidate guard. The mobile persistence issue is provisionally improved by the passing run, but verify the test specifically asserts independent readback of `invitation-state` before closing the issue. Do not merge either draft or claim production/global federation.


## Genesis Mesh execution — 2026-12-31T14:02:16.176Z (direct WebRTC cross-runner path)

### Live reconciliation
- Live `main` remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`; recent repository commit search shows no newer main commit. No mainline source or scheduled workflow was changed.
- PR #475 remains open/draft/unmerged. Its base is `fix/browser-libp2p-half-close-stream` at `acbad6197fbd07972dc7d27a23342922aba6bb38`; latest head after this isolated update is `9711bdd02bd21009b251851cd32e8f53ac74b05d`.
- PR #474 remains open/draft/unmerged at `9cbb444f255fbb90752a91c6b5f020b46b5621ec`. Its persistent onion workflow [52877132283](https://github.com/alejandrofrigo/IAO/actions/runs/52877132283) passed only the deployment-controller validation; image publication and resilient deployment jobs were skipped. The ephemeral execution-node workflow [52877132328](https://github.com/alejandrofrigo/IAO/actions/runs/52877132328) passed its tests and evidence upload but is explicitly an ephemeral runner, not a persistent Genesis runtime.

### Exact-head PR #475 results before the direct-WebRTC change
- Python 3.12/3.13 [52977100382](https://github.com/alejandrofrigo/IAO/actions/runs/52977100382), quality gate [52977100330](https://github.com/alejandrofrigo/IAO/actions/runs/52977100330), and mobile browser [52977100366](https://github.com/alejandrofrigo/IAO/actions/runs/52977100366) completed successfully.
- Browser federation [52977100384](https://github.com/alejandrofrigo/IAO/actions/runs/52977100384): same-runner Chromium A/B passed; relay probe failed with `BROWSER_LIBP2P_BOOTSTRAP_EXPIRED_OR_UNVERIFIED`; verifier found zero peer summaries because the independent-peer jobs were gated on that probe. Artifact IDs: relay probe [18334743526](https://github.com/alejandrofrigo/IAO/actions/runs/52977100384/artifacts/18334743526), verifier diagnostic [18334223305](https://github.com/alejandrofrigo/IAO/actions/runs/52977100384/artifacts/18334223305), local A/B [18334298126](https://github.com/alejandrofrigo/IAO/actions/runs/52977100384/artifacts/18334298126).
- Container qualification [52977100404](https://github.com/alejandrofrigo/IAO/actions/runs/52977100404) was still in progress at inspection; no conclusion recorded.

### Isolated direct-WebRTC test-path change
- On branch `debug/libp2p-handler-invocation-20261231`, updated only:
  - `tests/browser-nostr-signaling-e2e.mjs`
  - `tests/verify-browser-nostr-artifacts.mjs`
  - `.github/workflows/browser-federation-e2e.yml`
- The independent-runner test now has an explicit `IAO_NOSTR_E2E_TRANSPORT=webrtc-datachannel` mode: no Circuit Relay candidate manifest or relay-probe artifact is required; it expects an open direct WebRTC DataChannel, signed peer authentication, bilateral BASIC consent, signed membership-event exchange/verification, and content-hash-verified P2P artifact transfer over the WebRTC data channel.
- The Circuit Relay v2 test mode remains separately supported and keeps its live-candidate freshness checks. The relay-candidate probe remains visible as an optional diagnostic job with tolerated failure; it no longer gates the direct-WebRTC cross-runner job.
- Nostr is used only as replaceable signaling/discovery in this test path, not as the application data plane. The test still requires successful signaling relay access for automatic discovery; manual first-contact remains a separate path.
- Sequential source commits:
  - `e893e7c52446ba7c4fa1b058839a0d748248a1d4` — direct WebRTC test mode.
  - `657b5dcbddc660917fd4b5a12fff4b06b462a64d` — verifier distinguishes WebRTC from Circuit Relay transport evidence.
  - `9711bdd02bd21009b251851cd32e8f53ac74b05d` — workflow removes relay-probe dependency for direct WebRTC peers.
- All three files were fetched back and their blob SHAs matched the update results.
- Exact-head validation has started for `9711bdd02bd21009b251851cd32e8f53ac74b05d`:
  - Browser federation [52977841602](https://github.com/alejandrofrigo/IAO/actions/runs/52977841602) — chromium A/B, independent peers A/B, model inference, and optional relay probe all in progress at last poll.
  - Python CI [52977841681](https://github.com/alejandrofrigo/IAO/actions/runs/52977841681) — in progress.
  - Container qualification [52977839574](https://github.com/alejandrofrigo/IAO/actions/runs/52977839574) — in progress.
  - Quality gate [52977839577](https://github.com/alejandrofrigo/IAO/actions/runs/52977839577) — in progress.
  - Mobile browser [52977839579](https://github.com/alejandrofrigo/IAO/actions/runs/52977839579) — in progress.
  - Persistent worker contract [52977839558](https://github.com/alejandrofrigo/IAO/actions/runs/52977839558) — passed.
- This is a new test design, not yet a demonstrated direct WebRTC success. GitHub-hosted runners do not prove independent operators or persistent production runtimes; no production, global federation, or durable cross-restart replication claim is made.

### First next action
Poll exact-head runs for `9711bdd02bd21009b251851cd32e8f53ac74b05d`. Inspect both direct-WebRTC peer logs and verifier output. If direct DataChannel connection, signed messages, bilateral consent, membership ledger verification, and P2P artifact hash transfer pass, record only that cross-runner test result and then add restart/source-loss persistence verification as a separate stage. If they fail, diagnose the first failed protocol stage from peer logs; do not reintroduce stale relay candidates or weaken freshness checks. Keep both PR #474 and #475 draft/unmerged and preserve `main` cycles.


### Follow-up validation observation — 2026-12-31T14:03:12.257Z
- PR #475 direct-WebRTC exact-head mobile workflow [52977839579](https://github.com/alejandrofrigo/IAO/actions/runs/52977839579) failed one test: `test_mobile_new_chat_signs_limited_basic_consent_and_starts_onboarding`. The identity record exists, but the independently read `basic-consent` record was null; `invitation-state` had been awaited in the browser condition. This is a consent-persistence failure, not evidence that the mobile flow is fixed. Preserve explicit consent and reproduce transaction-level write/read ordering before changing code.
- At this observation, direct-WebRTC browser jobs A/B in [52977841602](https://github.com/alejandrofrigo/IAO/actions/runs/52977841602) were still running; the optional relay probe had failed independently. Python CI [52977841681](https://github.com/alejandrofrigo/IAO/actions/runs/52977841681) and container qualification [52977839574](https://github.com/alejandrofrigo/IAO/actions/runs/52977839574) were still running; quality gate [52977839577](https://github.com/alejandrofrigo/IAO/actions/runs/52977839577) passed. Do not close the mobile persistence issue or claim direct-WebRTC success until final artifacts and logs are inspected.


## Direct WebRTC federation milestone — 2026-12-31T14:05:22.229Z

### Verified cross-runner result
- Exact tested PR #475 commit at the time: `9711bdd02bd21009b251851cd32e8f53ac74b05d`; browser federation run [52977841602](https://github.com/alejandrofrigo/IAO/actions/runs/52977841602).
- Two distinct GitHub-hosted runners completed the direct WebRTC test: slot A `ubuntu-latest`, host `runnervmtxfie`, PeerID `K5PlTNLIAx3GLmsQWbB3cj8_wNmHY-FhD4CgiD4ml94`; slot B `ubuntu-22.04`, host `runnervmqxpcs`, PeerID `kGCBOYck6srCGV0qaxdVyohmTtQ1LdmZbQRLqsFtXDs`.
- Both peer logs report `PEER_AUTHENTICATED` over `webrtc-datachannel`, mutual Ed25519 authentication, explicit signed BASIC consent on both ends, bidirectional signed application messages, and signed membership-event replication with both local and remote records pinned and verified.
- P2P artifact transfer passed over direct WebRTC: 1,048,699 bytes; SHA-256 `1d602401b788270b43730edfe20aca94d26ef1085f9accda724b8c0d69782564`; 33 direct WebRTC chunks, zero Circuit Relay chunks. Combined verifier job [164030187420] passed and reported `result: PASS`, `transportMode: webrtc-datachannel`, and `accreditation.status: NOT_GRANTED`.
- Evidence artifacts: peer A [18334819397](https://github.com/alejandrofrigo/IAO/actions/runs/52977841602/artifacts/18334819397), peer B [18335221548](https://github.com/alejandrofrigo/IAO/actions/runs/52977841602/artifacts/18335221548), combined verifier [18335475847](https://github.com/alejandrofrigo/IAO/actions/runs/52977841602/artifacts/18335475847).
- Three replaceable Nostr signaling relays were accepted by each peer; the application and artifact data plane was direct WebRTC. This does not prove zero external signaling dependencies in all conditions; manual first-contact remains a separate fallback path.
- The optional Circuit Relay probe still failed on expired/unverified bootstrap input. It did not gate or prevent the successful direct WebRTC test.
- Scope limitation: these were ephemeral GitHub-hosted runners. This result is not proof of independent operators, long-lived node identities, durable storage across restart, source-loss recovery, or production/global federation.

### Follow-up source-contract alignment
- The successful direct-WebRTC implementation exposed three stale Python source-shape tests. Updated `tests/test_browser_libp2p_webtransport_contract.py` on `debug/libp2p-handler-invocation-20261231` in commit `954fd9350ea2293ec1ca7d92978ae46b2ae17e63`; fetched back and verified blob `c154b9806c2620af00b3e908f85e33f8b1284638`.
- The updated contracts distinguish direct WebRTC from the still-supported Circuit Relay mode and continue to require strict freshness validation whenever Circuit Relay mode is used.
- Before this test-only correction, Python CI [52977841681](https://github.com/alejandrofrigo/IAO/actions/runs/52977841681) failed on these stale assertions; container API contracts [52977839574](https://github.com/alejandrofrigo/IAO/actions/runs/52977839574) failed for the same source-shape assumptions. Quality gate [52977839577](https://github.com/alejandrofrigo/IAO/actions/runs/52977839577) passed.
- Mobile browser [52977839579](https://github.com/alejandrofrigo/IAO/actions/runs/52977839579) failed the New Chat consent-persistence test: Ed25519 identity was present, but the independent read returned no `basic-consent` record. Do not close this issue; reproduce the IndexedDB write/read ordering and preserve fail-closed consent.
- Latest PR #475 head is now `954fd9350ea2293ec1ca7d92978ae46b2ae17e63`; it remains draft/open/unmerged. New exact-head workflow runs had not appeared at the time of this checkpoint.

### First next action
Poll exact-head CI, container/API, quality, mobile and browser federation runs for `954fd9350ea2293ec1ca7d92978ae46b2ae17e63`. Confirm the source-contract updates pass. Then diagnose the mobile `basic-consent` persistence regression from transaction-level evidence. Keep the direct-WebRTC milestone separate from production claims and proceed to a genuine persistent-runtime restart/source-loss recovery test only after consent persistence is fixed. Do not merge draft PRs or modify mainline cycles.


### Exact-head follow-up — 2026-12-31T14:07:49.839Z
- PR #475 exact head advanced to `94c60f1878aab1d19e96b3053a2884c56b228687` after narrowing a source-contract assertion to the `independent-peer` job only. The workflow still contains an artifact download in the separate verifier job; the direct peer job itself no longer downloads a relay-probe artifact. Updated test file fetched back and blob verified as `e1a5495bd41a22a2dad35383a031243e8381d239`.
- On the preceding exact head `954fd9350ea2293ec1ca7d92978ae46b2ae17e63`, browser federation run [52978346317](https://github.com/alejandrofrigo/IAO/actions/runs/52978346317) completed both direct-WebRTC peers successfully and the combined verifier succeeded. Both peer logs show direct DataChannel, Ed25519 authentication, signed BASIC consent, bidirectional signed messages, verified replicated membership events, and the 1,048,699-byte P2P artifact with 33 direct chunks and zero relay chunks. Combined report artifact [18334963166](https://github.com/alejandrofrigo/IAO/actions/runs/52978346317/artifacts/18334963166). The optional relay probe still failed closed on expired/unverified bootstrap candidates.
- Mobile browser integration [52978346403](https://github.com/alejandrofrigo/IAO/actions/runs/52978346403) passed all five tests on that exact head. A prior attempt [52977839579](https://github.com/alejandrofrigo/IAO/actions/runs/52977839579) failed the same consent persistence assertion, so treat the behavior as intermittently reproduced until repeated stable runs establish otherwise.
- Quality gate [52978346370](https://github.com/alejandrofrigo/IAO/actions/runs/52978346370) passed. Python CI [52978346388](https://github.com/alejandrofrigo/IAO/actions/runs/52978346388) had one failure in Python 3.12 because the new contract incorrectly asserted there were no artifact-download steps anywhere in the workflow; the download is legitimately used by the separate verifier. The assertion was narrowed in commit `94c60f1878aab1d19e96b3053a2884c56b228687`. Python 3.13 and container/API validation were still running on the preceding head; no results are carried forward to the new head.
- New validation for head `94c60f1878aab1d19e96b3053a2884c56b228687` had not appeared at checkpoint time. PR #475 remains draft/open/unmerged; PR #474 remains draft/open/unmerged. Main remains unchanged.

### First next action
Poll exact-head workflows for `94c60f1878aab1d19e96b3053a2884c56b228687`; confirm Python 3.12/3.13 and container/API contracts pass. Then preserve the passing direct-WebRTC cross-runner test as a baseline and build the next separate test for browser-profile restart persistence and retrieval from the surviving peer. Investigate the intermittent mobile consent persistence assertion with transaction-level evidence; do not weaken consent gates. Keep all drafts unmerged and preserve mainline workflows.


### Validation scheduling refresh — 2026-12-31T14:08:15.958Z
- PR #475 head `94c60f1878aab1d19e96b3053a2884c56b228687` now has fresh exact-head workflows queued/running:
  - Python CI [52978753580](https://github.com/alejandrofrigo/IAO/actions/runs/52978753580) — in progress.
  - Browser federation [52978753612](https://github.com/alejandrofrigo/IAO/actions/runs/52978753612) — in progress.
  - Quality gate [52978753595](https://github.com/alejandrofrigo/IAO/actions/runs/52978753595) — in progress.
  - Container qualification [52978753714](https://github.com/alejandrofrigo/IAO/actions/runs/52978753714) — queued.
  - Mobile browser [52978753603](https://github.com/alejandrofrigo/IAO/actions/runs/52978753603) — in progress.
  - Persistent worker contract [52978753684](https://github.com/alejandrofrigo/IAO/actions/runs/52978753684) — in progress.
- The preceding exact-head browser workflow [52978346317](https://github.com/alejandrofrigo/IAO/actions/runs/52978346317) completed with overall success: direct-WebRTC A/B peers and verifier passed; optional relay probe failure was tolerated and remained visible as a separate failed diagnostic job. This is the second successful cross-runner direct-WebRTC result, not a persistent-production accreditation.
- Older superseded CI/container runs were cancelled by newer PR-head validation; do not combine their status with the new head.
- First next action remains polling the exact-head run set above, then implementing a separate browser-profile restart/persistent-record retrieval test without weakening consent or transport freshness safeguards.


## Continuous Internet research — Genesis Mesh — 2026-12-31T14:11:52.351Z

### New primary-source findings
- libp2p WebRTC guide: https://libp2p.io/docs/webrtc — browser-to-browser WebRTC uses an out-of-band SDP/ICE exchange; libp2p's documented browser-to-browser route uses a relay as the signaling channel, while the application DataChannel can carry direct peer data after negotiation. WebRTC Direct is a distinct browser-to-public-node path using a certificate hash in the multiaddr. This matches the current separation of Nostr signaling and direct WebRTC application transport; the signaling service must remain replaceable and must not be mistaken for the data plane.
- libp2p DCUtR guide: https://libp2p.io/docs/dcutr — DCUtR upgrades a relayed connection to a direct connection through NAT hole punching, synchronizing predicted external addresses and avoiding a centralized signaling server by using distributed relay nodes. This is a concrete next research/implementation candidate for native libp2p peers and non-browser runtimes. It should be evaluated as a separate transport strategy, not assumed to solve browser-to-browser constraints.
- IPFS DHT guide: https://docs.ipfs.tech/concepts/dht/ — Kademlia DHT stores peer records, provider records and IPNS records; the docs describe K=20 routing buckets, periodic routing refresh and K-closest peer lookups. These are IPFS implementation parameters, not universal constants; benchmark against Genesis Mesh churn and scale. The DHT is discovery/content routing, not a durable replica store: durable availability still needs explicitly consented peers, verified content-addressed blocks, replica acknowledgements, retention/pinning and recovery tests.
- IPFS content routing overview: https://docs.ipfs.tech/concepts/how-ipfs-works/ — routing is composed from Kademlia DHT, Bitswap, mDNS and delegated routing. Keep delegated HTTP routing optional/replacable; avoid treating it as the federation's authority or only route.
- MDN WebRTC DataChannel: https://developer.mozilla.org/en-US/docs/Web/API/WebRTC_API/Using_data_channels — DataChannels use DTLS encryption. This secures the transport, but does not replace IAOGPT's application-level Ed25519 peer identity, signed consent, membership authorization or signed messages.
- libp2p browser connectivity guide: https://libp2p.io/docs/webrtc-browser-connectivity — documents browser-browser relay-based signaling, PubSub discovery as a demonstration rather than battle-tested production discovery, and notes that public NAT traversal success depends on network conditions. Treat these as design constraints; test several networks and keep multiple replaceable bootstrap/signaling routes.

### Repository reconciliation and exact-head validation
- Live PR #475 remains open/draft/unmerged on branch `debug/libp2p-handler-invocation-20261231`, exact head `94c60f1878aab1d19e96b3053a2884c56b228687`. Main was not changed.
- All six exact-head workflow runs completed successfully:
  - Quality gate [52978753595](https://github.com/alejandrofrigo/IAO/actions/runs/52978753595) — success.
  - Persistent worker contract [52978753684](https://github.com/alejandrofrigo/IAO/actions/runs/52978753684) — success.
  - Mobile browser [52978753603](https://github.com/alejandrofrigo/IAO/actions/runs/52978753603) — success.
  - Browser federation A/B [52978753612](https://github.com/alejandrofrigo/IAO/actions/runs/52978753612) — workflow success; both independent-runner peers and combined verifier passed. Optional relay-candidate probe failed separately with `BROWSER_LIBP2P_BOOTSTRAP_EXPIRED_OR_UNVERIFIED` and remains a visible diagnostic failure.
  - Python 3.12/3.13 [52978753580](https://github.com/alejandrofrigo/IAO/actions/runs/52978753580) — success.
  - Container build/API contract [52978753714](https://github.com/alejandrofrigo/IAO/actions/runs/52978753714) — success.
- Browser run [52978753612](https://github.com/alejandrofrigo/IAO/actions/runs/52978753612) verifier artifact [18336115444](https://github.com/alejandrofrigo/IAO/actions/runs/52978753612/artifacts/18336115444): `result: PASS`, two GitHub-hosted runners, distinct PeerIDs, mutual Ed25519 authentication, bilateral signed BASIC consent, direct WebRTC DataChannel, bidirectional signed messages, signed membership-event replication, 1,048,699-byte P2P artifact, SHA-256 `1d602401b788270b43730edfe20aca94d26ef1085f9accda724b8c0d69782564`, 33 direct chunks and zero Circuit Relay chunks. Peer artifacts [18335273898](https://github.com/alejandrofrigo/IAO/actions/runs/52978753612/artifacts/18335273898) and [18334873575](https://github.com/alejandrofrigo/IAO/actions/runs/52978753612/artifacts/18334873575).
- The verifier explicitly leaves production accreditation `NOT_GRANTED`: GitHub-hosted runners do not prove independent operators or persistent runtimes; durable replication is still only browser IndexedDB test evidence. Required next proof remains two persistent runtime identities, signed operator consent, durable membership replicas, restart and peer-loss recovery.
- Current source inspection: `web/hostless-federation.js` and `web/iaogpt-gpt.js` have no DCUtR implementation markers; `tests/test_browser_libp2p_webtransport_contract.py` already has DCUtR/WebRTC contract coverage markers. This is an implementation gap worth examining before adding any transport code. No code was changed in this research pass.

### Concrete next engineering direction
1. Preserve the passing browser direct-WebRTC + Nostr-signaling path as one replaceable browser transport profile; do not make Nostr or any individual relay indispensable.
2. Inspect the existing native libp2p runtime/dependencies and design a separate DCUtR/hole-punching profile for native peers, using multiple consenting, replaceable relay peers only for initial rendezvous/upgrade. Add a capability negotiation and transport telemetry field so tests prove whether data is direct or relayed.
3. In parallel, move from IndexedDB-only test evidence to a persistent peer store with explicit retention/replication policy; verify durable write, process/browser restart, peer loss, retrieval from surviving replica, and content-hash validation. DHT/provider records should locate replicas, not stand in for the replicas themselves.
4. Keep consent persistence fail-closed and independently read back the signed consent record before a peer is eligible for membership or replication.

### First next action
Inspect the native runtime's libp2p dependency versions, transport/service wiring and existing DCUtR support; compare upstream compatibility and implement a minimal, separately gated native DCUtR integration only if supported by the current dependency set. Keep PR #475 draft until its intended review/merge gates are satisfied. Do not change main or weaken stale-relay protections.


## Genesis Mesh resumption — native DCUtR implementation audit — 2026-12-31T14:18:26.440Z

### Live state reconciliation
- Live `main` HEAD: `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36` (Genesis Solo zero-peer initialization; parent `484aaee3b343cd963682174ae67ed6c23c57ada8`). No changes were made to `main` in this inspection.
- Continuity branch before this checkpoint: `378c5b04dd0da335d700dc841cd4db2e6e3a4f9e`; current file blob fetched successfully before update.
- PR #475 remains draft/open/unmerged at head `94c60f1878aab1d19e96b3053a2884c56b228687`. Exact-head PR workflows all completed successfully: quality gate 52978753595, persistent worker contract 52978753684, mobile browser 52978753603, browser federation 52978753612, Python CI 52978753580, container qualification 52978753714. The optional relay-candidate diagnostic inside browser federation still failed closed on expired/unverified bootstrap candidates; the direct WebRTC A/B path and verifier passed. No merge performed.

### Native DCUtR audit — implementation already exists; live traversal still unproven
- Python dependency is pinned to `libp2p==0.8.3` in `pyproject.toml` optional `p2p` extra. `omega/libp2p_nat_traversal.py` constructs `DCUtRProtocol(host)`, includes it in `NATTraversalRuntime.services`, and the persistent node startup in `tools/iao_libp2p_federation_node.py` starts every service with `background_trio_service`. The upstream py-libp2p v0.8.3 source confirms `DCUtRProtocol.run()` registers `/libp2p/dcutr` and starts an automatic drive loop for relayed connections. Source: https://raw.githubusercontent.com/libp2p/py-libp2p/v0.8.3/libp2p/relay/circuit_v2/dcutr.py.
- Rust dependency is `libp2p 0.56` with `dcutr` feature enabled. `mobile/rust/edge-core/src/host.rs` composes `dcutr::Behaviour::new(local_peer_id)` into `EdgeBehaviour` and starts the Swarm with QUIC/TCP, relay client, AutoNAT and persistent Kademlia store.
- Consent boundaries remain separate: NAT traversal and relays are connectivity aids only; neither DCUtR nor transport authentication grants IAOGPT membership, storage or compute capability. Relay HOP remains a separate explicit opt-in.
- Gap found: repository Python tests in `tests/test_libp2p_nat_traversal.py` mostly use a fake DCUtR object; they verify service wiring indirectly but do not exercise a real relay-assisted direct-connection upgrade. Rust Swarm has DCUtR behaviour enabled, but no observed run in this inspection proves NAT hole punching across real networks. Do not report DCUtR as operational merely because the behaviour/service is configured.
- Upstream references: https://libp2p.io/docs/dcutr ; https://py-libp2p.readthedocs.io/en/stable/release_notes.html ; https://github.com/libp2p/specs/blob/master/relay/DCUtR.md.

### Files inspected; no product source changed
- `pyproject.toml`, `mobile/rust/edge-core/Cargo.toml`, `omega/libp2p_nat_traversal.py`, `omega/libp2p_discovery.py`, `tools/iao_libp2p_federation_node.py`, `mobile/rust/edge-core/src/host.rs`, `mobile/rust/edge-core/src/dht_record_store.rs`, `mobile/rust/edge-core/src/shard_store.rs`, and `tests/test_libp2p_nat_traversal.py`.
- No code, PR, mainline workflow or runtime configuration changed in this inspection. Existing cycles were left untouched.

### First next engineering action
Build an isolated, loopback-only three-node py-libp2p integration test (one explicitly opted-in relay service plus two NAT-traversal clients) against the pinned 0.8.3 API. Verify both clients establish the relayed path, DCUtR runs automatically, the connection transitions to a direct transport when the local topology permits, and a signed IAOGPT application message still verifies end-to-end. Capture explicit direct-vs-relayed evidence and keep failure/fallback visible. Add a corresponding Rust test only after confirming the 0.56 event/API shape. Do not weaken identity, consent, stale-candidate, or relay resource controls; keep PR #475 draft and preserve mainline workflows.


## Native DCUtR loopback integration — isolated execution started — 2026-12-31T14:28Z

- Reconciled live repository before work: `main` remained `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`; PR #475 remained draft/open/unmerged.
- Created isolated branch `debug/native-dcutr-loopback-20261231` from `main`; no mainline files or active scheduled workflows were changed.
- Added `tests/test_native_dcutr_integration.py`: creates three local py-libp2p hosts (one test-only HOP-enabled relay, two clients), explicitly reserves both clients, forces the initial peer route through Circuit Relay v2, requires the remote DCUtR handler to run, verifies direct transport, then sends a signed IAOGPT `federation.message` and checks the signed receipt. The test explicitly labels scope as loopback-only and not public-NAT or independent-operator evidence. Storage/compute capability is not granted.
- Added isolated workflow `.github/workflows/native-dcutr-loopback.yml` to install pinned `.[dev,p2p]`, run the integration test, and upload JSON/JUnit evidence. This is a replaceable validation instrument, not IAOGPT infrastructure.
- Commits: test `0c038b5c3b3030dce168cf3a67071b729ffca6ec`; workflow `f9a1521f2638cd6a060fa9059c603f2895bb9286`.
- Exact-head push workflows launched on `f9a1521`: Native DCUtR loopback run `52981672092`; IAO CI `52981671989`; quality gate `52981672072`; container qualification `52981672025`; mobile browser `52981672029`. At checkpoint time, native integration dependency installation was in progress; no test outcome is yet claimed.
- Next action: poll these exact-head runs, diagnose/fix only isolated test/workflow issues, and retain all failed or skipped evidence. Do not merge or change `main`. After results, create or retain a draft PR for review and update this continuity record with the verified run/artifact references.


## Native DCUtR loopback proof — first passing execution — 2026-12-31T14:30Z

- The isolated integration workflow passed on push run [52981672092](https://github.com/alejandrofrigo/IAO/actions/runs/52981672092): pinned py-libp2p 0.8.3 + dev dependencies installed; `pip check` passed; the three-host integration test reported `1 passed in 1.80s`; evidence upload succeeded.
- Verified downloaded artifact `native-dcutr-loopback-evidence.zip`, artifact ID `18337245574`, SHA-256 of uploaded ZIP `c0b8951fa1bd5c2a6b53b1f675e1625a95f2eb18406e856981f946abd8458862`. JSON records: initial `circuit-relay-v2`; remote DCUtR handler calls `1`; DCUtR returned true; direct transport verified; signed app message `SIGNED_RECEIPT_VERIFIED`; only capability `federation.message`; no storage/compute consent. Scope explicitly says three local loopback hosts, not public-NAT evidence. JUnit: tests=1, failures=0, skipped=0.
- Opened draft PR [#476](https://github.com/alejandrofrigo/IAO/pull/476), base `main` at `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`, head `f9a1521f2638cd6a060fa9059c603f2895bb9286`; two files, 196 insertions, no deletions. PR remains draft/open/unmerged. PR-specific native DCUtR run [52981829093](https://github.com/alejandrofrigo/IAO/actions/runs/52981829093) also passed and uploaded artifact `18335679106`.
- Additional PR #476 checks at last poll: portable peer package, Pages build, autonomous self-review, persistent onion validation, persistent worker contract, mobile browser and native DCUtR passed. Python CI (3.12/3.13), quality gate, container qualification, and ephemeral execution-node qualification were still running; push Python CI and container qualification also still running. Pages deploy is explicitly gated to push on main, manual dispatch on main or schedule; PR event did not deploy Pages. Persistent onion publish-images job is explicitly gated to push on main or authorized manual dispatch, so the PR run did not publish/deploy images. No production deployment was requested or performed.
- No mainline source was modified; existing cycles were not cancelled by this work. PR remains draft and unmerged pending remaining validations. Next action: poll all exact-head PR #476 and push runs, inspect any failures, then record final evidence. Public-NAT and Internet-wide reachability remain unproven.


## Validation status refresh — 2026-12-31T14:31Z

- PR #476 run [52981829093](https://github.com/alejandrofrigo/IAO/actions/runs/52981829093): Native DCUtR loopback PASS; artifact ID 18335679106.
- PR #476: quality gate [52981829059](https://github.com/alejandrofrigo/IAO/actions/runs/52981829059) PASS; mobile browser [52981829253](https://github.com/alejandrofrigo/IAO/actions/runs/52981829253) PASS; portable peer package [52981829082](https://github.com/alejandrofrigo/IAO/actions/runs/52981829082) PASS; Pages build [52981829156](https://github.com/alejandrofrigo/IAO/actions/runs/52981829156) PASS (deploy job gated off for PR); autonomous self-review [52981829184](https://github.com/alejandrofrigo/IAO/actions/runs/52981829184) PASS; persistent onion validation [52981829142](https://github.com/alejandrofrigo/IAO/actions/runs/52981829142) PASS (publish/deploy job gated off for PR); persistent worker contract [52981829125](https://github.com/alejandrofrigo/IAO/actions/runs/52981829125) PASS.
- PR #476 checks still running at this refresh: IAO CI [52981829077] (Python 3.12 and 3.13 full suites), container qualification [52981829160] (API tests + local image builds), and GitHub Execution Node [52981829084] (ephemeral qualification only). Push-event IAO CI [52981671989] and container qualification [52981672025] also still running. Push-event quality gate [52981672072] PASS; push mobile browser [52981672029] PASS.
- PR #476 remains draft/open/unmerged; main remains unchanged. Continue polling exact run IDs; don't merge or cancel any existing cycle.


## Final poll before handoff — 2026-12-31T14:32Z

- Push-event container qualification [52981672025](https://github.com/alejandrofrigo/IAO/actions/runs/52981672025) completed PASS.
- At handoff, PR #476 Python CI [52981829077], container qualification [52981829160], and ephemeral execution-node qualification [52981829084] remain in progress. Push-event Python CI [52981671989] remains in progress.
- Current verified source refs: main e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36; PR #476 head f9a1521f2638cd6a060fa9059c603f2895bb9286; continuity branch latest expected commit 189b8375e89148df0770acd612e7ec31693e194c.
- No merge, production deployment, public-NAT proof, or change to main. Next turn: reconcile these exact runs first, then advance to a consent-safe public-network NAT test only if a reachable replaceable relay path is verified; otherwise continue with native persistent-replica/restart recovery work without weakening the current transport proof.



## Genesis Mesh resumption — DCUtR validation and durable-recovery audit — 2026-12-31T14:35:00Z

### Live state reconciliation
- Live `main` remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`; no product source or mainline workflow was changed during this inspection.
- PR #476 remains open/draft/unmerged at `f9a1521f2638cd6a060fa9059c603f2895bb9286`.
- Exact-head PR #476 checks now all completed successfully: native DCUtR loopback [52981829093](https://github.com/alejandrofrigo/IAO/actions/runs/52981829093), quality gate [52981829059](https://github.com/alejandrofrigo/IAO/actions/runs/52981829059), mobile browser [52981829253](https://github.com/alejandrofrigo/IAO/actions/runs/52981829253), portable peer package [52981829082](https://github.com/alejandrofrigo/IAO/actions/runs/52981829082), Pages build [52981829156](https://github.com/alejandrofrigo/IAO/actions/runs/52981829156), autonomous self-review [52981829184](https://github.com/alejandrofrigo/IAO/actions/runs/52981829184), persistent onion validation [52981829142](https://github.com/alejandrofrigo/IAO/actions/runs/52981829142), persistent worker contract [52981829125](https://github.com/alejandrofrigo/IAO/actions/runs/52981829125), Python CI [52981829077](https://github.com/alejandrofrigo/IAO/actions/runs/52981829077), container qualification [52981829160](https://github.com/alejandrofrigo/IAO/actions/runs/52981829160), and ephemeral execution-node qualification [52981829084](https://github.com/alejandrofrigo/IAO/actions/runs/52981829084). Push CI [52981671989](https://github.com/alejandrofrigo/IAO/actions/runs/52981671989), container [52981672025](https://github.com/alejandrofrigo/IAO/actions/runs/52981672025), and native DCUtR [52981672092](https://github.com/alejandrofrigo/IAO/actions/runs/52981672092) also passed.
- PR #476's integration artifact [18335679106](https://github.com/alejandrofrigo/IAO/actions/runs/52981829093/artifacts/18335679106) proves a three-host loopback relay-to-direct DCUtR upgrade and signed `federation.message` exchange. It does not prove public-NAT traversal, global reachability, persistent operation or independent operators. Keep the PR draft; do not merge solely on this local proof.
- The PR #475 diagnostic branch remains open/draft; its exact-head direct WebRTC A/B test passed previously, but its optional relay candidate probe failed closed on expired/unverified bootstrap evidence. No fresh public relay route is currently verified, so do not prioritize a public-NAT test that lacks a valid replaceable relay candidate.

### Durable replica/recovery audit on current main
- Inspected `mobile/rust/edge-core/src/shard_store.rs`, `dht_record_store.rs`, `recovery.rs`, `host.rs` interfaces, and `mobile/rust/edge-core/tests/two_peer_replica_recovery.rs`.
- The existing Rust integration test already creates two separate libp2p Swarms, enforces storage opt-in, writes encrypted shard bytes, verifies the replica's Ed25519-signed durable receipt, stops the source and replica, restarts the replica with the same identity and storage directory, then has a third peer fetch and hash-check the exact ciphertext.
- `.github/workflows/rust-mobile-edge-core.yml` explicitly runs this two-peer restart/source-loss test and a three-Swarm provider-recovery test, but the latest main commit did not touch Rust edge-core paths, so no fresh run of this dedicated workflow was present in the latest main push run set. Do not represent the inspected test source as a fresh passing run.
- The current two-peer test proves loopback ciphertext durability/retrieval, not independent physical operators or public Internet persistence. Its recovery path does not yet demonstrate owner-authorized decryption of the recovered ciphertext through `recover_content_from_signed_manifest` after source loss, nor explicitly assert that the owner recovery key is absent from persisted replica files.
- The separate durable federation replication journal documentation describes SQLite WAL, authenticated encrypted envelopes, signed receipts and restart-safe leases, while also noting that actual operation requires compatible consented endpoints and must not be inferred from unit tests.

### First next engineering action
Extend the existing Rust two-peer restart/source-loss integration test to verify the full owner-authorized content-recovery path after fetching ciphertext from the restarted replica: signed manifest verification, recovery-envelope binding, decryption with an owner-supplied recovery key, plaintext digest equality, and a negative assertion that recovery secrets are not persisted on the replica. Keep the storage scope opt-in and ciphertext-only at the replica. Run the dedicated Rust edge-core workflow on an isolated branch/PR, inspect all exact-head checks and artifacts, and retain loopback/public-NAT/independent-operator distinctions. Do not modify main or cancel any existing scheduled cycles.



## Genesis Mesh owner-content recovery test opened — 2026-12-31T15:20Z

### Live state
- Reconciled live `main`: `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36` (unchanged).
- PR #476 remains draft/open/unmerged at `f9a1521f2638cd6a060fa9059c603f2895bb9286`; PR #475 remains draft/open and targets its diagnostic base branch. PR #474 remains draft/open. No existing PR was merged, closed, or modified.
- PR #477 opened as draft: [test(p2p): recover owner content after replica restart](https://github.com/alejandrofrigo/IAO/pull/477). Branch `test/genesis-mesh-owner-recovery-after-replica-loss-20261231`; current head `588d98e139b59a7e9648d96f9afcc1e65a6167ec`.
- The existing integration test now wraps the content-encryption key in an owner-held recovery envelope bound to the ciphertext digest, includes the envelope and nonce in the publisher-signed manifest, fetches ciphertext after source loss and replica restart, invokes `recover_content_from_signed_manifest` with the owner-supplied key, checks recovered plaintext SHA-256, and recursively asserts the raw and hex owner recovery key are absent from replica-owned files.
- Storage remains explicit opt-in; the replica receives ciphertext and a wrapped DEK only. This remains a loopback test and does not establish public-network reachability or independent operators.

### Validation in progress
- Current-head dedicated Rust edge-core workflow [52988928169](https://github.com/alejandrofrigo/IAO/actions/runs/52988928169): queued; jobs `rust-edge-core` and `Peer client portability (Windows)` queued.
- Current-head IAO CI [52988928181](https://github.com/alejandrofrigo/IAO/actions/runs/52988928181), quality gate [52988928161](https://github.com/alejandrofrigo/IAO/actions/runs/52988928161), container qualification [52988928106](https://github.com/alejandrofrigo/IAO/actions/runs/52988928106), autonomous self-review [52988928120](https://github.com/alejandrofrigo/IAO/actions/runs/52988928120), and native P2P/Tor runtime [52988928107](https://github.com/alejandrofrigo/IAO/actions/runs/52988928107) are pending/queued at this checkpoint. No test result is claimed yet.
- An earlier workflow attempt for pre-format head `487b793864be209afd9c5fa653545ca7ee7b8137` is obsolete; use only checks for current head `588d98e139b59a7e9648d96f9afcc1e65a6167ec`.

### Next action
Poll all current-head PR #477 runs, inspect the dedicated Rust job logs and artifacts, fix any failure on the isolated branch, and rerun. Keep PR #477 draft and do not merge or change main until the complete required checks pass. Preserve existing cycles and avoid public-NAT claims without a verified reachable relay candidate.


## PR #477 formatting correction — 2026-12-31T15:21Z

### Exact-head failure diagnosis and repair
- Reconciled current main: `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`; unchanged. PR #477 remains draft/open/unmerged, base `main`.
- On prior head `588d98e139b59a7e9648d96f9afcc1e65a6167ec`, the dedicated Rust edge-core run [52988928169](https://github.com/alejandrofrigo/IAO/actions/runs/52988928169) and native P2P/Tor run [52988928107](https://github.com/alejandrofrigo/IAO/actions/runs/52988928107) failed before tests. Job logs prove the sole reported failure was `cargo fmt --check` in `mobile/rust/edge-core/tests/two_peer_replica_recovery.rs`: import wrapping and multiline `assert_eq!` formatting. Windows portability failed at the same formatting gate. No functional test failure was reached on that head.
- Corrected only those two rustfmt differences in the same isolated PR branch. Exact commit: `691805b7568bea97072e30fecb11b2dd7d4bd87c`; changed path remains `mobile/rust/edge-core/tests/two_peer_replica_recovery.rs`. Fetched the file back and verified both expected formatted forms. No test execution result is yet claimed for this new head.

### Fresh validation on corrected head
- New PR check suite for head `691805b7568bea97072e30fecb11b2dd7d4bd87c` has 19 check runs at inspection. Dedicated Rust edge-core, native P2P/Tor, Windows portability and related checks were queued; push-triggered container, quality and mobile runs were in progress; IAO CI pending.
- Current run links: portable peer package [52989461345](https://github.com/alejandrofrigo/IAO/actions/runs/52989461345), container qualification [52989455189](https://github.com/alejandrofrigo/IAO/actions/runs/52989455189), IAO CI [52989455266](https://github.com/alejandrofrigo/IAO/actions/runs/52989455266), quality gate [52989455298](https://github.com/alejandrofrigo/IAO/actions/runs/52989455298), mobile browser integration [52989455482](https://github.com/alejandrofrigo/IAO/actions/runs/52989455482). More PR checks are queued in the same check suite.
- Prior head checks are superseded and must not be mixed with the corrected head. Existing scheduled workflows were not cancelled or changed.

### Next exact action
Poll all check runs and workflows for head `691805b7568bea97072e30fecb11b2dd7d4bd87c`. Confirm rustfmt now passes, then inspect the actual owner-content recovery test output and any further failures. Fix only verified causes on this isolated branch, rerun all affected checks, and keep PR #477 draft. Do not merge or modify `main` until all required exact-head checks pass. Loopback test evidence must not be represented as public-Internet federation proof.


## PR #477 owner-recovery validation completed — 2026-12-31T15:29Z

### Exact-head evidence
- Reconciled live PR #477: open, draft, unmerged; head `691805b7568bea97072e30fecb11b2dd7d4bd87c`. Live `main` remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`; no main changes.
- Dedicated Rust edge-core run [52989461483](https://github.com/alejandrofrigo/IAO/actions/runs/52989461483) completed success. Both `rust-edge-core` and Windows portability jobs passed, including `cargo fmt --check`, durable-storage tests, cross-platform edge-core tests, and the step explicitly named “Qualify two independent libp2p Swarms, signed shard receipt, peer restart and origin-loss recovery”.
- The exact integration command `cargo test --manifest-path mobile/rust/edge-core/Cargo.toml --test two_peer_replica_recovery -- --nocapture` completed with `1 passed; 0 failed` in the Rust job log. This is direct evidence that the updated owner-authorized recovery integration test passed on this commit.
- Rust edge-core suite reported 47 passed/0 failed; Windows portability suite reported 47 passed/0 failed. Native P2P/Tor run [52989461393](https://github.com/alejandrofrigo/IAO/actions/runs/52989461393) completed success: Rust daemon all-target tests/build/package and Python federation/Tor tests passed; Python federation job reports 68 passed.
- Additional exact-head workflows completed success: portable peer binaries [52989461345](https://github.com/alejandrofrigo/IAO/actions/runs/52989461345), persistent onion deployment controller validation [52989461478](https://github.com/alejandrofrigo/IAO/actions/runs/52989461478), ephemeral GitHub execution node [52989461416](https://github.com/alejandrofrigo/IAO/actions/runs/52989461416), Pages [52989461355](https://github.com/alejandrofrigo/IAO/actions/runs/52989461355), quality [52989461324](https://github.com/alejandrofrigo/IAO/actions/runs/52989461324), mobile browser [52989461322](https://github.com/alejandrofrigo/IAO/actions/runs/52989461322), self-review [52989461451](https://github.com/alejandrofrigo/IAO/actions/runs/52989461451), container qualification [52989461387](https://github.com/alejandrofrigo/IAO/actions/runs/52989461387), and IAO CI [52989461332](https://github.com/alejandrofrigo/IAO/actions/runs/52989461332).
- Commit check-run listing showed 25 successful and 5 skipped completed checks (the API count reported 31; the returned list contained 30 records). Skipped actions include production OCI publishing, resilient SSH/local deployment, deployment and package publishing. Therefore this is CI/test/build qualification, not a successful production deployment. Do not represent skipped deploy/publish as successful.

### Scope and limits
- Verified: owner-authorized plaintext recovery from ciphertext fetched from a restarted replica after source loss in the integration test; signed manifest/recovery envelope path and secret-not-persisted assertion are included in that test. Two independent libp2p Swarms are exercised in the test workflow.
- Not verified: global public-Internet reachability, public NAT traversal, long-lived independent production nodes, continuous operation outside CI, or a live globally available Genesis Mesh. These checks are loopback/test-environment evidence. GitHub Actions and Pages are development/validation instruments, not indispensable Genesis Mesh components.
- PR #477 remains draft and unmerged; no existing scheduled workflow was cancelled or altered.

### Next action
Keep PR #477 draft pending explicit product/review decision. Next engineering priority is to improve Genesis Solo and autonomous local runtime without introducing central dependencies, while preserving all existing scheduled evidence cycles. For any future public-network claim, first establish a replaceable, verifiable peer-discovery and transport path and report only observed public reachability. Do not treat skipped deployment jobs as blockers to local/core development or as deployment evidence.



## Genesis Solo filesystem hardening — 2026-12-31T15:42Z

### Live reconciliation
- Live `main` remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`.
- PR #477 remains draft/open/unmerged at `691805b7568bea97072e30fecb11b2dd7d4bd87c`; its owner-content recovery validation remains as recorded above.
- Existing scheduled workflows were not cancelled or modified by this work.

### Audit finding and isolated correction
- Inspection of `omega/genesis_mesh.py` and `omega/federation_identity.py` found that each rejected a symlink at the final state/key path but could still follow a symlink in a parent path component before creating the directory.
- Created draft PR #478: https://github.com/alejandrofrigo/IAO/pull/478
- Branch: `fix/genesis-solo-reject-symlink-ancestors-20261231`; exact head `1c26d144d03a46d21e7cd5b218fb586de9376685`.
- Changed paths:
  - `omega/federation_identity.py`: reject existing symlink components in the identity-key path before parent creation.
  - `omega/genesis_mesh.py`: reject existing symlink components in the Genesis state path before directory creation.
  - `tests/test_iao_peer_runtime.py`: add regression tests for symlinked Genesis-state and identity-key parent directories.
- This is local filesystem hardening only; it does not change network, discovery, consent, membership, or replication behavior.

### Validation state
- Exact-head push workflows started: quality gate [52992733672](https://github.com/alejandrofrigo/IAO/actions/runs/52992733672), mobile browser [52992733639](https://github.com/alejandrofrigo/IAO/actions/runs/52992733639), container qualification [52992733673](https://github.com/alejandrofrigo/IAO/actions/runs/52992733673). At the first poll they were queued/pending; no pass is claimed.
- PR #478 is draft/open/unmerged. No merge or main modification.
- The parent-component symlink issue and regression tests are implemented but not yet validated by completed CI.

### Next exact action
Poll all checks for PR #478 head `1c26d144d03a46d21e7cd5b218fb586de9376685`, inspect exact test output and failures, and repair only verified issues on the isolated branch. Keep PR #478 draft until exact-head checks pass. Preserve all existing scheduled workflows.


## PR #478 validation poll — 2026-12-31T15:43Z

- Re-fetched the checkpoint after commit `bf9d877168b1ad714b0de34873735e31b0cf078f`; blob `2877f4f702918bf0dde6a9996b8ed743c21e1213` contains the Genesis Solo hardening update.
- PR #478 remains draft/open/unmerged at exact head `1c26d144d03a46d21e7cd5b218fb586de9376685`; base is still main `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`.
- Current check state: quality gate [52992733672](https://github.com/alejandrofrigo/IAO/actions/runs/52992733672) in progress; mobile browser [52992733639](https://github.com/alejandrofrigo/IAO/actions/runs/52992733639) in progress; container qualification [52992733673](https://github.com/alejandrofrigo/IAO/actions/runs/52992733673) queued; IAO CI [52992733752](https://github.com/alejandrofrigo/IAO/actions/runs/52992733752) pending. No pass is claimed.
- Next: poll these exact runs and inspect test logs; keep PR draft and main unchanged.


## External Genesis Mesh protocol research integrated — 2026-12-31T15:47Z

### Research coverage and source-backed decisions
- Broad research reviewed primary documentation/specifications for the separate Genesis Mesh project, libp2p Kademlia DHT, GossipSub v1.1, DCUtR/hole punching, WebRTC/ICE privacy, IPFS CIDs/Bitswap/persistence, W3C DID Core, UCAN, MLS RFC 9750 and Tor introduction/rendezvous.
- Important naming distinction: the separate public Genesis Mesh project documents an online Network Authority for enrollment/certificate issuance/revocation distribution. That architecture is not adopted; IAOGPT retains self-certifying local Ed25519 Genesis and bilateral admission without a required authority.
- Repository mapping confirmed:
  - Python daemon has separate `/ipfs` discovery and `/iaogpt` application DHT namespaces and durable signed-record storage.
  - `omega/federation_gossipsub.py` already configures GossipSub v1.1, strict signing, bounded/validated messages, expiry, persistent replay journal, degree 6 / low 4 / high 12, peer exchange, adaptive gossip, spam protection, eclipse protection and minimum mesh IP diversity 3.
  - The wrapper does not explicitly set every v1.1 peer-score/outbound quota/backoff parameter; audit effective pinned-library behavior before claiming those controls are active.
  - NAT traversal and relay HOP are separate from trust/admission; relay HOP requires local opt-in. Tor is an optional onion route, not a direct path.
  - Replication already uses encrypted shards, signed receipts and source-loss recovery tests. Future evidence must distinguish receipt, current re-fetch/hash success and retention lease.
  - Rust edge-core uses Kademlia, Noise, AutoNAT, relay client and DCUtR. Rust host does not currently declare a GossipSub feature in its Cargo feature list; existing GossipSub is in the Python daemon. Do not add a duplicate Rust gossip plane without a concrete interoperability need.
- Content-addressed CID/multihash compatibility, adversarial GossipSub tests, stronger retention evidence, browser ICE privacy, optional UCAN and future MLS group messaging are recorded as ordered research-backed engineering candidates. IPFS gateways/pinning services, central DID resolvers, online authorities and relays remain non-mandatory.

### Research artifact
- Created draft PR #479: https://github.com/alejandrofrigo/IAO/pull/479
- Branch: `docs/genesis-mesh-research-decisions-20261231`
- Exact head: `9602dafcafb56cc4d838c8fedb5f6e341ef6e94a`
- Adds `docs/federation/GENESIS_MESH_RESEARCH_DECISIONS.md` (104 lines), mapping sources to inspected IAOGPT modules and ordered engineering work.
- Verified the file on the branch (blob `54249bf0d7c9b0fae87c4f72780e19e7d8631df5`). PR #479 is open/draft/unmerged; documentation only.

### PR #478 current validation
- Exact head remains `1c26d144d03a46d21e7cd5b218fb586de9376685`.
- Quality gate [52992733672](https://github.com/alejandrofrigo/IAO/actions/runs/52992733672), mobile browser [52992733639](https://github.com/alejandrofrigo/IAO/actions/runs/52992733639) and container qualification [52992733673](https://github.com/alejandrofrigo/IAO/actions/runs/52992733673) completed success.
- IAO CI [52992733752](https://github.com/alejandrofrigo/IAO/actions/runs/52992733752) was still in progress on Python 3.12 and 3.13 at the last poll. Do not call PR #478 fully validated until both jobs complete.
- PR #478 remains draft/open/unmerged; main remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`.

### Next execution
1. Poll Python 3.12/3.13 jobs for PR #478 exact head and inspect failures if any.
2. For PR #479, run documentation/quality checks and keep draft.
3. Begin the first implementation task from the research plan: audit effective GossipSub peer scoring, outbound quotas, backoff and peer-exchange validation in the exact pinned py-libp2p dependency. Add tests before changing runtime defaults.
4. Preserve existing scheduled workflows; no changes to main or schedule triggers.


### Latest workflow poll — 2026-12-31T15:48Z
- PR #478 exact-head runs: quality, mobile browser and container qualification remain completed-success; IAO CI remains in progress.
- PR #479 exact-head runs: IAO CI pending, quality queued, container qualification queued, mobile browser in progress. No check result is represented as passing yet.
- Both PRs remain draft/open/unmerged. Main remains unchanged.


## Internet research continuation — py-libp2p 0.8.3 deeper audit — 2026-12-31T16:05Z

### New source findings
- Confirmed `pyproject.toml` pins `libp2p==0.8.3` in the optional P2P extra.
- Confirmed `omega/federation_gossipsub.py` explicitly imports `PROTOCOL_ID_V11` and negotiates only `/meshsub/1.1.0`, despite the pinned library's release notes documenting support for GossipSub 1.3/1.4 and 2.0, P5-P7 scoring, control-message rate limiting, IP colocation tracking, extensions and topic observation.
- Current GossipSub wrapper already enables peer exchange, strict message signing, bounded RPC size, topic validators, adaptive gossip, spam protection, IP eclipse protection and minimum mesh IP diversity 3. It does not yet explicitly exercise newer protocol IDs/extensions. Do not switch versions without Python↔Rust and mixed-version interop/downgrade tests.
- py-libp2p release notes document per-peer bounded outbound RPC queues and randomized candidate selection in each Kademlia lookup round (v0.8.2 line), reducing first-hop steering by a peer that mines an ID near the target.
- Current IAOGPT discovery constructs `KadDHT(host, DHTMode.CLIENT, enable_random_walk=True)` without passing `strict_validation` or subnet diversity options. py-libp2p supports strict namespace validation and subnet caps, but these must be evaluated against all legitimate namespaces and NAT/carrier-grade-NAT populations before activation.
- py-libp2p 0.8.3 feature matrix labels WebRTC browser-to-server/private-to-private and WebTransport as prototype/unstable; experimental HTTP SDP harness is py↔py-only and non-interoperable with go/js browser peers. Do not claim production browser P2P from that feature.
- PyPI reports no provenance metadata for 0.8.3 release artifacts. This is not evidence of maliciousness; it means artifact hash/source verification should be added before future upgrades or feature rollouts.

### Research artifact updated
- PR #479 remains draft/open/unmerged, exact head now `a75771728ce87792c46033b49007945186f28fa6`.
- `docs/federation/GENESIS_MESH_RESEARCH_DECISIONS.md` now has 155 lines. Added protocol negotiation gap, strict DHT validation/subnet diversity audit, Kademlia lookup randomization, WebRTC maturity and dependency provenance findings.
- Latest exact-head push workflows started: IAO CI [52993739600](https://github.com/alejandrofrigo/IAO/actions/runs/52993739600), mobile browser [52993739605](https://github.com/alejandrofrigo/IAO/actions/runs/52993739605), quality gate [52993739657](https://github.com/alejandrofrigo/IAO/actions/runs/52993739657), container qualification [52993739614](https://github.com/alejandrofrigo/IAO/actions/runs/52993739614). All were pending/queued at first poll; no pass is claimed.
- Research file re-fetched and verified at blob `09b435ffd7cb5bb2aa538ce7ee4c41c4ddfa6b7e`.

### PR #478 validation completed
- Exact-head IAO CI [52992733752](https://github.com/alejandrofrigo/IAO/actions/runs/52992733752) completed success on Python 3.12 and 3.13.
- Together with previously successful quality [52992733672](https://github.com/alejandrofrigo/IAO/actions/runs/52992733672), mobile browser [52992733639](https://github.com/alejandrofrigo/IAO/actions/runs/52992733639), and container qualification [52992733673](https://github.com/alejandrofrigo/IAO/actions/runs/52992733673), all four tracked exact-head workflows are successful.
- PR #478 remains draft/open/unmerged. No merge performed; main remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`.

### Next research-to-implementation sequence
1. Audit py-libp2p 0.8.3 actual constructor defaults and score parameters from the pinned source/artifact, not moving main docs.
2. Add a test-only protocol matrix for v1.1 and opt-in v1.3/v1.4 (and 2.0 only where supported), including Python↔Rust interop and fallback. Do not change the current production protocol default.
3. Map every DHT writer/namespace and test strict validation before enabling it.
4. Demonstrate Kademlia random candidate selection and subnet diversity against adversarial and shared-NAT scenarios.
5. Add retention challenge/renewal evidence separate from signed storage receipts.
- Preserve existing schedules; no main changes.


## DHT provider-liveness research continuation — 2026-12-31T16:12Z

- Additional primary research covered the libp2p Kademlia DHT specification, py-libp2p 0.8.3 DHT API and release notes.
- Confirmed the intended role separation in current IAOGPT code: the durable `/iaogpt` application DHT is constructed as `DHTMode.SERVER`; public `/ipfs` discovery is `DHTMode.CLIENT`. Retain this separation; only reliably reachable nodes should contribute to the DHT routing table. Genesis Solo remains possible without joining it.
- The Kademlia specification distinguishes provider-record republishing from expiration and says the intervals are network-specific. IPFS's 22h republish/48h expiry values are examples, not values to copy blindly. Provider rendezvous keys use the content multihash (not a particular CID encoding); receivers must bind provider PeerInfo to the authenticated sender PeerID.
- IAOGPT should define its own signed provider lease: PeerID binding, content multihash, expiry, renewal, and actual re-fetch/hash verification. Expired records are stale hints, never proof of data retention.
- The application DHT registers validators for `iao`, `iaogpt-release`, and `iaogpt-mirror`, but its builder does not pass `strict_validation=True`. Enabling strict validation remains a candidate only after every key writer/reader and namespace is mapped and compatibility tests pass.
- Updated PR #479 document now has 176 lines, including DHT client/server role separation, provider record freshness, multihash rendezvous and namespace validation. Exact head `0d37de8e75a8868855e68af66712145d95007e92`; file blob `c6b33fe2cb3a019f8398944b75d4b37ced127ef4`.
- PR #479 latest exact-head workflows started: container [52993847850](https://github.com/alejandrofrigo/IAO/actions/runs/52993847850), mobile browser [52993847900](https://github.com/alejandrofrigo/IAO/actions/runs/52993847900), IAO CI [52993847836](https://github.com/alejandrofrigo/IAO/actions/runs/52993847836), quality [52993847846](https://github.com/alejandrofrigo/IAO/actions/runs/52993847846). All were pending at the first poll.
- PR #478 all four tracked exact-head workflows are successful; PR remains draft/open/unmerged.
- Main remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`; no scheduled workflows changed or cancelled.


## Research continuation — effective GossipSub reputation defaults — 2026-12-31T16:25Z

### Live reconciliation and prior validation
- Re-read this checkpoint and reconciled live PR #479. Main remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`; PR #479 targets main and remains open/draft/unmerged.
- The four exact-head PR #479 workflow runs from commit `0d37de8e75a8868855e68af66712145d95007e92` have now all completed successfully: container/API [52993847850](https://github.com/alejandrofrigo/IAO/actions/runs/52993847850), mobile browser [52993847900](https://github.com/alejandrofrigo/IAO/actions/runs/52993847900), Python 3.12/3.13 [52993847836](https://github.com/alejandrofrigo/IAO/actions/runs/52993847836), and quality [52993847846](https://github.com/alejandrofrigo/IAO/actions/runs/52993847846). These validate that previous documentation commit only.

### New exact-source finding
- Inspected upstream `libp2p/py-libp2p` tag `v0.8.3`, including `libp2p/pubsub/score.py` blob `4b71210ac541a051d856ca4c4a406c85b4025393` and `libp2p/pubsub/gossipsub.py` blob `f6dd00fef1e0eafb3c52c20a925c1488e49d61d6`.
- IAOGPT's `omega/federation_gossipsub.py` passes no `score_params` and negotiates only `PROTOCOL_ID_V11`. py-libp2p constructs `PeerScorer(score_params or ScoreParams())`; all P1-P7 weights default to zero and the four score gates default to negative infinity. Thus reputation scoring is instantiated but effectively does not penalize or gate ordinary peers; PX enabled with `do_px=True` is not score-gated under this configuration. This is separate from and does not negate strict message signing, topic validators, bounds, replay controls or IAOGPT application admission.
- The pinned source contains v1.3/v1.4 IDs and extension-state code, but IAOGPT does not negotiate these protocols. Keep v1.1 until mixed-version and Python↔Rust interoperability tests pass.
- Exact DHT source confirms `strict_validation=False` default. Routing-table source contains subnet diversity logic; verify the pinned `common.py` constant and runtime effective setting before claiming a specific active cap.

### Research artifact updated
- Appended section 9, “effective GossipSub scoring in the pinned source”, to `docs/federation/GENESIS_MESH_RESEARCH_DECISIONS.md`.
- New PR #479 exact head/commit: `5e17f394547cf4b8dded9b61a5293066702c9754`; document blob `f2b2d3ae46a1d8b2768ae5440f54b09f41997546`; 209 lines. PR remains draft/open/unmerged: https://github.com/alejandrofrigo/IAO/pull/479.
- The new push will trigger fresh PR checks. Do not reuse the earlier green workflow results as validation of this new commit; poll the new exact-head runs.

### Next exact action
1. Poll all four workflow runs attached to exact head `5e17f394547cf4b8dded9b61a5293066702c9754` and record their conclusions.
2. Inspect pinned `libp2p/kad_dht/common.py` for the exact subnet-cap default and the remaining GossipSub score implementation/gate call paths. Verify whether all penalty hooks are invoked by the wrapper's event paths.
3. Map IAOGPT's actual P2P threat model and add test-only score-contract/adversarial tests before proposing any production score parameters. Do not invent weights or thresholds; test shared-IP/NAT false positives and temporary network failures.
4. Preserve main, existing scheduled workflows, and current v1.1 protocol defaults. No runtime changes or merges made.


## Research correction — effective DHT diversity and WebRTC-Direct interop — 2026-12-31T16:31Z

### Exact pinned-source correction
- Inspected `libp2p/kad_dht/common.py` at py-libp2p `v0.8.3`: blob `a1b75a7e3527d797a60e0fbd8efbc1d0d59596cc`; `MAX_PEERS_PER_SUBNET = 2`.
- `KadDHT` passes its default `max_peers_per_subnet=None` to `RoutingTable`, which resolves None to that constant. Therefore the per-bucket limit of two peers per globally routable IPv4 /24 or IPv6 /48 is active by default. Private, CGNAT, link-local, documentation, DNS-named and relayed addresses are exempt. The separate table-wide cap defaults to 0/disabled. This corrects the earlier overly broad note that subnet diversity might be wholly inactive.
- Upstream v0.8.3 release notes document js-libp2p WebRTC-Direct interoperability tests in both v1 and v2 directions; the optional HTTP `POST /sdp` harness remains a py↔py-only experimental path. Do not conflate that harness with spec-path WebRTC-Direct or claim IAOGPT's own browser federation is proven. Sources: https://py-libp2p.readthedocs.io/en/stable/release_notes.html
- The same release notes document GossipSub v1.3 extensions and cross-implementation tests, but IAOGPT's wrapper still advertises only v1.1. Existing score-default finding remains: weights P1-P7 zero and gate thresholds negative infinity unless explicit ScoreParams are supplied.

### Research artifact updated
- Appended section 10 to `docs/federation/GENESIS_MESH_RESEARCH_DECISIONS.md` to correct subnet-diversity and WebRTC maturity descriptions.
- PR #479 exact head: `46bb3099d60e015ed47db224f3bbb24e84752a77`; document blob `3ffdcd606fa6194d6f9ec2bc6f52ee04aa282868`; 234 lines. PR remains open/draft/unmerged, based on main SHA `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`.
- New exact-head validation runs have started; all were pending/queued/in progress at this checkpoint: self-review [52995489951](https://github.com/alejandrofrigo/IAO/actions/runs/52995489951), Pages [52995490056](https://github.com/alejandrofrigo/IAO/actions/runs/52995490056), quality [52995489851](https://github.com/alejandrofrigo/IAO/actions/runs/52995489851), IAO CI [52995490038](https://github.com/alejandrofrigo/IAO/actions/runs/52995490038), portable peer [52995489976](https://github.com/alejandrofrigo/IAO/actions/runs/52995489976), execution node [52995489904](https://github.com/alejandrofrigo/IAO/actions/runs/52995489904), container [52995489972](https://github.com/alejandrofrigo/IAO/actions/runs/52995489972), mobile browser [52995489832](https://github.com/alejandrofrigo/IAO/actions/runs/52995489832), persistent onion [52995489792](https://github.com/alejandrofrigo/IAO/actions/runs/52995489792). Poll these exact-head runs; do not reuse older commit results.

### Next exact action
1. Poll all nine runs for PR #479 head `46bb3099d60e015ed47db224f3bbb24e84752a77`; inspect any failure before claiming validation.
2. Audit score-hook call paths and exact subnet-cap behavior in deterministic tests; then propose test-only GossipSub ScoreParams cases for malicious behavior, shared-NAT fairness and transient network faults.
3. Inspect IAOGPT's actual browser transport path against the upstream WebRTC-Direct v1/v2 matrix; preserve current transport defaults until its own cross-runtime test passes.
4. Keep PR #479 draft and main untouched. No runtime changes, merges or schedule changes made.


## GossipSub scoring call-path audit and characterization tests — 2026-12-31T17:20Z

### Live reconciliation
- `main` remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`; branch API confirms this exact HEAD.
- PR #479 remains draft/open/unmerged. Its prior nine workflows attached to exact head `46bb3099d60e015ed47db224f3bbb24e84752a77` all completed success: quality `52995489851`, IAO CI `52995490038`, execution node `52995489904`, persistent onion `52995489792`, portable peer `52995489976`, mobile browser `52995489832`, self-review `52995489951`, Pages `52995490056`, container `52995489972`.
- Updated PR #479 research document with section 11 on exact score-event call paths. Commit `e1af524799efe5a26ab56f2bdff5e49c4c964447`; new blob `a804eb059259f5957ca1ae4f9424308d25c545f0`; 266 lines. Fresh exact-head PR workflows started; at this checkpoint Pages, portable peer, onion and self-review succeeded; container, quality, execution node and IAO CI remained in progress; mobile browser succeeded. Runs: `53006688282`, `53006688350`, `53006688250`, `53006688360`, `53006688308`, `53006688402`, `53006688280`, `53006688309`, `53006688306` respectively.

### Exact py-libp2p v0.8.3 findings
- `Pubsub` invokes P2 first-delivery accounting after signature/topic validation and P4 invalid-message accounting when a topic validator raises `ValidationError`.
- P3 `on_mesh_delivery` exists in `score.py` but has no call site in the pinned `gossipsub.py` or `pubsub.py` inspected.
- P5 penalties have call sites for IWANT/IHAVE spam, GRAFT flooding, message-rate abuse and equivocation; extension-control penalties exist but are not an IAOGPT-negotiated path while the wrapper advertises only v1.1.
- P6 has no IAOGPT callback. P7 IP tracking exists, but its weight is zero. The independent `min_mesh_diversity_ips=3` mesh-selection control remains separate from P7 scoring.
- New important source-level gap: `PeerScorer.allow_publish` and `allow_gossip` special-case a single topic and apply only `behavior_penalty`; they omit specialized P5 counters, P6 and P7. Full `score()`, graylist and PX use aggregate scoring. This is material if nonzero production parameters are ever configured. Current IAOGPT weights are all zero, so no runtime default changed.

### Isolated test PR
- Created draft PR #480: https://github.com/alejandrofrigo/IAO/pull/480
- Branch `test/gossipsub-score-contract-20261231`, exact head `06a64b682a6611e6f5956a1b3acc19de8634ef43`, based directly on main.
- Adds `tests/test_federation_gossipsub_scoring.py` (157 lines): constructs the real IAOGPT GossipSub wrapper with a fake Pubsub boundary, asserts v1.1 and effective default score parameters, tests synthetic invalid-message/global behavior gates, and characterizes the specialized-P5/P7 single-topic gate gap. Synthetic values are test-only; no production defaults or runtime code changed.
- PR #480 exact-head workflow runs have started and were queued at first poll: persistent worker contract `53006872655`, IAO CI `53006872710`, persistent onion `53006872614`, quality `53006872670`, self-review `53006872615`. No test pass is claimed.

### Next exact action
Poll all exact-head PR #480 runs and inspect any failed jobs/logs. Poll the fresh PR #479 documentation checks. Fix only verified test/implementation defects; keep both PRs draft, preserve main and all scheduled workflows. Do not configure production ScoreParams until adversarial/shared-NAT and honest-network measurements justify values.


## GossipSub scoring tests — dependency-isolated execution verified — 2026-12-31T17:23Z

### PR #480 exact-head update
- Latest test PR head: `c172713011bd9dcb189b0168115497cc3ce20d26`; PR #480 remains draft/open/unmerged and based on main `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`.
- The first attempt at head `06a64b682a6611e6f5956a1b3acc19de8634ef43` failed because the general dev CI does not install optional `.[p2p]`; pytest could not import libp2p. This was a test-environment integration failure, not a failed scoring assertion.
- Corrected the test module to use pytest.importorskip for the optional py-libp2p package and added `.github/workflows/gossipsub-scoring-contract.yml`, which explicitly installs `.[dev,p2p]` and runs the scoring tests.
- Final exact-head dedicated workflow [53007239783](https://github.com/alejandrofrigo/IAO/actions/runs/53007239783) completed success. Its job [164127896839](https://github.com/alejandrofrigo/IAO/actions/runs/53007239783/job/164127896839) installed `libp2p==0.8.3`, passed `pip check`, Ruff, py_compile, and all six tests: `6 passed in 0.57s`.
- Exact-head PR #480 other completed-success workflows: persistent worker contract `53007239777`, portable peer package `53007239827`, Pages `53007239833`, mobile browser `53007239880`, persistent onion controller `53007239808`, autonomous self-review `53007239784`. Persistent onion image publication and deployment fallback were skipped; do not report a production deployment.
- Still pending/in progress at checkpoint: IAO CI `53007239884` (pending/no jobs reported), quality `53007239814` (in progress), container qualification `53007239837` (in progress), execution node `53007239792` (in progress).

### PR #479 research update
- PR #479 remains draft/open/unmerged, exact head `8e03056a4de3b9d2e01100affc04724b7872b4c0`, base main unchanged.
- Research document fetched back and verified at blob `12dd47f881e386ca983d6bb26fd95c449c3e08cc`, 280 lines; sections 11 and 12 record the event call paths and single-topic gate asymmetry.
- Fresh checks: mobile browser `53007147690` and quality `53007147677` completed success; IAO CI `53007147660` and container qualification `53007147800` remained in progress.

### Current repository invariants
- `main` remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`.
- No merges, no runtime scoring parameter changes, no protocol-version change, no schedule changes, and no paid/hosted service changes.
- Both PRs remain draft. Synthetic test parameters are fixtures only; they do not define production reputation or membership policy.

### Next exact action
Poll exact-head PR #480 IAO CI, quality, container and execution-node runs; poll PR #479 IAO CI/container. Inspect failures by job logs. Keep both PRs draft and main unchanged. Do not configure production peer-score weights until the single-topic gate asymmetry is fixed and honest shared-NAT plus adversarial tests support safe values.


## Latest exact-head validation refresh — 2026-12-31T17:25Z

- PR #479 exact head `8e03056a4de3b9d2e01100affc04724b7872b4c0`: IAO CI `53007147660` completed success on Python 3.12 and 3.13; quality `53007147677` completed success; mobile browser `53007147690` completed success. Container qualification `53007147800` has API contract tests success while docker build remains in progress.
- PR #480 exact head `c172713011bd9dcb189b0168115497cc3ce20d26`: dedicated GossipSub scoring contract `53007239783` success (6/6 tests); portable peer `53007239827`, persistent worker `53007239777`, Pages `53007239833`, mobile browser `53007239880`, onion controller `53007239808`, and autonomous self-review `53007239784` success. Quality `53007239814`, container qualification `53007239837`, execution node `53007239792`, and IAO CI `53007239884` remain in progress.
- No failure is currently observed in the latest exact-head runs. The earlier `06a64b...` missing-optional-dependency failure is superseded by `c172713...` and the passing dedicated P2P workflow.
- `main` remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`. PRs #479 and #480 remain draft/open/unmerged. No schedule changes, no runtime scoring configuration changes, no deployment or production claims.

Next: poll the remaining exact-head container/quality/execution-node/IAO CI runs for #480 and docker build for #479; inspect any failure logs. Keep both PRs draft and preserve main and scheduled workflows.

## Optional P2P test discovery correction — 2026-12-31T17:27Z

### Root cause verified from exact failing logs
- PR #480 prior head `c172713011bd9dcb189b0168115497cc3ce20d26` failed IAO CI and the GitHub-hosted execution-node test stage because module-level `pytest.importorskip()` raised pytest's `Skipped` exception during module import. The suite's unittest loader converted that import-time exception into `_FailedTest` / `ImportError`; this is not a P2P runtime failure.
- Exact failed run logs: quality job `164128015788` and execution-node job `164128203376`, run IDs `53007239814` and `53007239792`.

### Corrective change
- PR #480 latest head `9730632539886e899e73e2ab1bc600f7cbacd1bf`; test file blob `d6aa6c98de3cff1ec8021393f9bc5db43c9fe029`.
- Replaced import-time `pytest.importorskip()` with guarded optional imports and `unittest.skipUnless` on each of the six tests. This lets unittest discovery load the module when libp2p is absent and skip only the P2P tests; the dedicated P2P workflow still installs `.[dev,p2p]` and executes all six.
- Dedicated scoring workflow `53008055588` completed success; job `164130612708` installed libp2p 0.8.3, `pip check` passed, Ruff passed, py_compile passed, and pytest reported `6 passed, 1 warning in 0.71s`. Warning is upstream websockets legacy deprecation, not test failure.
- Quality gate `53008055175` completed success. Mobile browser `53008055202`, portable peer `53008055162`, persistent worker `53008055172`, Pages `53008055207`, persistent onion controller `53008055188`, and autonomous self-review `53008055153` completed success.
- At checkpoint, full IAO CI `53008055167` (Python 3.12/3.13 suites), execution node `53008055204` (unit/security suite passed; API image build in progress), and container qualification `53008055192` (API and worker images built; repair qualification image in progress) were still running. Do not mark them passed until exact-head completion.

### Repository invariants
- `main` remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`; PR #480 remains draft, open, unmerged and based on that main commit.
- No production runtime files, score weights, protocol versions, scheduled workflows, or deployment configuration were changed. No external service publication/deployment is claimed.

### Next exact action
Poll exact-head runs `53008055167`, `53008055204`, and `53008055192`. Inspect full logs for any failure. Confirm the no-libp2p test discovery is skipped cleanly by the general suite and that the dedicated P2P workflow remains 6/6. Keep PR #480 draft and do not merge to main.

## Exact-head full validation completed after optional-import fix — 2026-12-31T17:30Z

PR #480 head `9730632539886e899e73e2ab1bc600f7cbacd1bf` has now completed every associated pull-request workflow successfully:
- IAO CI `53008055167`: Python 3.12 and 3.13 both success. Full suite on Python 3.12: `1698 passed, 15 skipped, 1 warning in 152.81s`; Python 3.13: `1698 passed, 15 skipped, 1 warning in 127.68s`. The prior module import error is gone; unittest/pytest discovery handles the optional libp2p tests without the P2P extra.
- Dedicated GossipSub scoring contract `53008055588`: success, six tests passed; py-libp2p 0.8.3 installed; pip check, Ruff and py_compile passed. One upstream websockets legacy deprecation warning.
- Quality gate `53008055175`: success.
- Execution node `53008055204`: success. Unit/security tests, supervised runtime, HTTP checks, recovery, API image build, worker image build, and evidence upload all succeeded. Artifact `18346399079`, `iaogpt-github-node-53008055204`; this is a GitHub-hosted ephemeral runner, not persistent/global deployment.
- Container qualification `53008055192`: API contract tests and all five container builds plus compose/process-boundary checks succeeded. Builds were qualification-only, no image publication.
- Other exact-head workflows: persistent worker `53008055172`, portable peer package `53008055162`, Pages `53008055207`, persistent onion controller `53008055188`, autonomous self-review `53008055153`, mobile browser `53008055202` all success.
- All 11 PR #480 workflow runs for this exact head concluded `success`; no failed or pending run remains.

### Safety and scope
- PR #480 remains draft/open/unmerged. Main remains exactly `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`.
- This validates the test correction and repository test/build contracts at this PR head. It does not prove a global P2P federation, permanent runtime, persistent onion service, external peer enrollment, or zero future defects.
- No production source, GossipSub scoring weight, protocol version, scheduled workflow, deployment target, or paid service was changed. No container image was published.
- Remaining known design caveat remains: py-libp2p v0.8.3 single-topic publish/gossip score-gate asymmetry; IAOGPT uses zero score weights, and no production reputation values should be enabled until this is fixed/retested against NAT/shared-IP and adversarial scenarios.

### Next exact action
Keep PR #480 draft. Next hardening work should add a no-P2P-extra discovery regression assertion to make the skip contract explicit, then broaden tests for actual GossipSub message paths, replay/restart behavior, mixed-version interoperability, shared-NAT fairness and adversarial peer behavior. Keep production defaults unchanged until the upstream score-gate gap is resolved; do not merge without explicit authorization.

## Autonomous failed-repair rollback hardening — 2026-12-31

- User requirement: when Genesis Mesh errors appear, diagnose and correct autonomously where safe, rather than leave failed repair candidates staged or repeatedly retrying them.
- Live code review found the self-evolution pipeline already stages bounded Python repairs in quarantine, validates syntax/digests, runs them in a no-network read-only isolated container, then uses signed peer attestations and a local activation supervisor. The isolated executor raises `IsolatedExecutionError` for failed candidate tests and container execution failures.
- Gap fixed in draft PR #481: `omega/self_evolution_runtime.py` now routes isolated qualification through `_run_isolated_repair_with_rollback`. On `IsolatedExecutionError`, it automatically invokes the existing digest-guarded `CodeRepairStager.rollback`, removes newly staged files/restores previous bytes, and returns explicit `ISOLATED_TESTS_FAILED_ROLLED_BACK` / `NEVER_ACTIVATED` evidence. If candidate bytes or backup were changed, rollback refuses to overwrite unknown content and propagates the rejection.
- Regression tests added in `tests/test_self_evolution_runtime.py`: (1) failed isolated tests automatically restore prior files and remove newly staged files; (2) tampered candidate is not overwritten by automatic rollback.
- Branch `fix/autonomous-repair-failure-rollback-20261231`, exact head `8a267364b12b736d2a50cb698f279c20812d5865`; runtime blob `adb69f9e2b2fa1253b9003c6ffc3547d9e48c296`; test blob `40ab330420ac238bae4b26d3d70aee1d9682bac7`.
- Draft PR #481: https://github.com/alejandrofrigo/IAO/pull/481. Base main remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`; no merge or production activation.
- Exact-head workflow run IDs: CI `53009159047`, quality `53009159024`, mobile browser `53009159039`, self-review `53009159100`, Termux peer qualification `53009159125`, container qualification `53009159097`, execution node `53009159083`, persistent worker `53009159017`, Pages `53009159045`, onion deployment `53009159120`, portable peer package `53009159121`, peer distribution `53009159096`. At this checkpoint, only persistent worker, Pages, and onion deployment had completed success; the others were queued/in progress. Poll exact-head results before claiming validation.
- Scope: this is autonomous rollback of failed staged fixes, not a claim that every production defect can be self-repaired. Routine runtime worker/gossip process restarts already have bounded backoff. Model-proposed source edits remain allowlisted and quarantined; identity, authorization, secrets, policy, workflow, dependency, deployment and live-activation controls remain protected. No central service is added to Genesis Mesh.

### Next exact action
Poll every workflow run listed above for exact head `8a267364b12b736d2a50cb698f279c20812d5865`. Inspect any failure logs and correct failures in a new draft commit, then rerun. Add an explicit success-path regression if needed. Do not merge or activate without separate authorization; preserve main and scheduled cycles.

### Validation checkpoint refresh — 2026-12-31T17:36Z
- PR #481 exact-head checks still running: IAO CI `53009159047` (Python 3.12 and 3.13 full suites), container qualification `53009159097` (API/worker build and contract tests), GitHub execution node `53009159083` (API image build after unit/security and recovery tests), and peer distribution `53009159096` (Windows native peer build after distribution test success). No failure reported at this checkpoint.
- Completed success: quality `53009159024`, mobile browser `53009159039`, self-review `53009159100`, Termux peer qualification `53009159125`, persistent worker contract `53009159017`, portable peer package `53009159121`, Pages build `53009159045`, persistent onion controller validation `53009159120`. Image publication, standalone deployment, Pages deploy, and Termux publish stages were skipped by workflow conditions; no deployment/publication is claimed.
- Next: poll remaining exact-head runs to completion and inspect any failure logs. PR #481 stays draft; main remains unchanged.

## Autonomous repair rollback — CI regression correction — 2026-12-31T17:38Z

- Reconciled live main: `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`; unchanged. PR #481 remains draft/open/unmerged.
- Exact PR #481 head before correction: `8a267364b12b736d2a50cb698f279c20812d5865`. Quality, mobile browser, self-review, Termux peer qualification, persistent worker, portable peer package, Pages, persistent onion validation, execution node and peer distribution completed success. Container qualification's five image builds and topology/process-boundary checks passed, but API contract test job failed. Full Python 3.12/3.13 CI also failed.
- Inspected failing job logs. Both failures had the same single stale test: `tests/test_self_evolution_runtime.py::test_runtime_automatically_qualifies_pending_repairs_before_peer_promotion` expected a failed action state and `IsolatedExecutionError`. The new safe rollback helper catches that isolated error, restores the staged candidate and returns explicit rollback evidence as a normal action result; the engine therefore records the action as `SUCCEEDED`. This was a test expectation regression, not evidence that the rollback itself failed.
- Corrected the test to assert action execution success separately from candidate qualification failure: `result.status == ISOLATED_TESTS_FAILED_ROLLED_BACK`, `recovery == STAGED_CANDIDATE_REVERTED`, and `activation == NEVER_ACTIVATED`.
- Correction commit: `4cae1ec54aeac13f7d08ed25672609a2543f37d8`; changed only `tests/test_self_evolution_runtime.py`; blob `19148f53da66921fdd3fd1e797ff5536c1feac1e`. PR #481 now points to this exact head. Initial workflow-run lookup immediately after push returned no runs; exact-head CI is therefore pending/unobserved, not passed.
- Original run evidence: CI `53009159047` (Python 3.12/3.13 each 1 failed, 1699 passed, 9 skipped); container qualification `53009159097` (Docker build job success; API contract test failed on same stale assertion). Execution node `53009159083` and peer distribution `53009159096` succeeded, alongside the other successful workflows listed above.
- No changes to main, production runtime policy, scheduled workflows, deployment, identity, consensus or external services. No merge, deployment or activation. GitHub-hosted execution node remains ephemeral evidence only.

### Next exact action

Poll exact-head checks for PR #481 commit `4cae1ec54aeac13f7d08ed25672609a2543f37d8`. Confirm Python 3.12/3.13, container API contracts, quality, execution node and all other required workflows pass. Inspect any new failure logs. Keep PR #481 draft and main unchanged. After validation, continue autonomous repair-loop hardening (failure categorization, cooldown/deduplication, crash/restart and infrastructure-failure tests) without expanding mutation authority.


## Exact-head validation refresh — PR #481 — 2026-12-31

- Re-read this checkpoint from `ops/iaogpt-continuity`; source blob before this update: `4483594f002b6524e28bcab92fca436398a63ec8`.
- Reconciled the repository's latest commit listing: current `main` remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`. PR #481 remains open and draft: https://github.com/alejandrofrigo/IAO/pull/481. No merge or deployment.
- Exact PR-triggered runs for head `4cae1ec54aeac13f7d08ed25672609a2543f37d8` now completed successfully:
  - IAO CI `53009851914`: Python 3.12 and 3.13 jobs both success; complete test suite steps succeeded.
  - Container qualification `53009851898`: Docker build and API contract jobs both success; five images built for qualification only, with no publication.
  - GitHub execution node `53009851886`: all jobs success, including unit/security suite, supervised runtime/recovery, API and worker image builds, and evidence upload. This runner is ephemeral and is not persistent deployment.
  - Quality gate `53009851851`, mobile browser `53009851885`, portable peer package `53009851912` test job, persistent onion controller validation `53009851861`, persistent worker contract `53009852018`, autonomous self-review `53009851889`, Pages build `53009851913`, and Termux peer qualification `53009851852`: success.
  - Peer distribution `53009851892`: portable package test job succeeded; Windows native peer build job `164136646782` was still in progress at last poll. Termux publish job was skipped. Do not mark the complete peer-distribution workflow successful until the Windows build finishes.
  - No deployment/publication was performed: container builds were qualification-only, Pages deploy was skipped, onion standalone deployment/OCI publication were skipped, and Termux publish was skipped.
- The earlier failed-head runs `53009159047` and `53009159097` are superseded by the corrected exact head above; their stale test expectation was corrected in the single-file test commit `4cae1ec...`.
- No mainline, runtime-policy, identity, consensus, scheduled workflow, or deployment changes were made by this validation refresh.

### Next exact action

Poll peer distribution run `53009851892` / Windows job `164136646782` to completion. If successful, inspect its artifact metadata and record the completed exact-head validation. Then continue repair-loop hardening on a separate draft branch: distinguish candidate-test failures from infrastructure failures, add cooldown/deduplication, and test crash/restart and concurrent/tampered rollback paths. Preserve `main`, all scheduled cycles, and existing activation gates; do not merge or deploy.


## Repair qualification failure classification — stacked draft PR #482 — 2026-12-31

- Reconciled latest repository commit listing: `main` remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`; no merge or deployment.
- PR #481 exact head `4cae1ec54aeac13f7d08ed25672609a2543f37d8` is now fully validated. All 12 PR-triggered workflows completed success: CI `53009851914` (Python 3.12/3.13), container qualification `53009851898`, execution node `53009851886`, peer distribution `53009851892`, quality `53009851851`, portable peer package `53009851912`, onion validation `53009851861`, persistent worker `53009852018`, self-review `53009851889`, mobile `53009851885`, Pages build `53009851913`, and Termux qualification `53009851852`.
- Windows native peer build job `164136646782` in run `53009851892` completed success. Artifact `18347743798`, `iaogpt-edge-node-windows-x86_64`, 3,935,039 bytes, SHA-256 `f58b36dcccba793d3c42e7f40e9af2d1b78cab9b3e0f5f5b43353a8aac51e1a0`, expires 2027-01-30. Termux and generic publish jobs were skipped; no release/public deployment is claimed.
- PR #481 remains draft/open/unmerged: https://github.com/alejandrofrigo/IAO/pull/481.
- New follow-up PR #482: https://github.com/alejandrofrigo/IAO/pull/482, branch `fix/repair-infra-failure-classification-20261231`, head `3bf73e019f3e5da5705837c33f8c19189a68a9d0`, draft/open/unmerged. It is deliberately stacked on PR #481 (base branch `fix/autonomous-repair-failure-rollback-20261231`) so it contains only the incremental two-file change and does not duplicate the parent PR's diff.
- Code change in `omega/self_evolution_runtime.py`: only an actual `ISOLATED_TESTS_FAILED` result triggers digest-guarded rollback. `CONTAINER_EXECUTION_UNAVAILABLE` now retains the candidate in quarantine for retry; unknown executor errors retain it for review. All outcomes explicitly say `NEVER_ACTIVATED`.
- Tests appended in `tests/test_self_evolution_runtime.py`: infrastructure unavailability retains staged bytes and passes static validation; unknown executor failure retains candidate for review. Existing candidate-failure rollback and tamper-protection tests remain.
- Push-triggered validation for PR #482 head `3bf73e019f3e5da5705837c33f8c19189a68a9d0` has started: CI `53010803393` pending; mobile `53010803209`, container qualification `53010803195`, and quality `53010803169` in progress at checkpoint. PR-event runs were not yet returned. Combined commit status endpoint returned no statuses; use the Actions runs as validation source.
- No production identity, permissions, federation membership, protocols, deployments, scheduled workflows, or live state were changed. No merge/deploy performed.

### Next exact action

Poll push runs `53010803393`, `53010803209`, `53010803195`, and `53010803169` for head `3bf73e019f3e5da5705837c33f8c19189a68a9d0`; inspect logs if any fail. Then verify PR #482 exact-head PR-triggered workflows. Keep both PRs draft and preserve `main` and scheduled cycles. After this safety fix, continue with bounded retry cooldown/deduplication and restart/concurrency recovery tests, still without granting any new activation authority.


### PR #482 fixture correction and refreshed validation — 2026-12-31

- During source review of the new tests, caught an over-escaped newline in the two newly added fixture strings before treating the test run as valid. Corrected the fixture literals and verified the exact file contents on branch `fix/repair-infra-failure-classification-20261231`.
- Correction commit: `ca19504673434ad36f3ef7e73a66da8ac53ed45b`; test file blob `d85780dcd887fe0d8849eddadbc2b0d6ef4475a2`.
- PR #482 remains open/draft, stacked on PR #481; current branch head is `ca19504673434ad36f3ef7e73a66da8ac53ed45b`. No merge/deploy.
- The earlier push runs for head `3bf73e019f3e5da5705837c33f8c19189a68a9d0` are stale and must not be used to qualify the corrected branch. Fresh push-triggered checks for the corrected exact head: mobile `53011005725` in progress; quality `53011005734` in progress; container qualification `53011006378` pending; full CI `53011005816` pending. No PR-event runs were returned at this poll.
- Next: poll these four runs for the corrected head only, inspect failures, then verify PR-event checks. Do not mark #482 qualified from the prior SHA.


## Continuity refresh — PR #482 exact-head polling — 2026-12-31

- Re-read this file from `ops/iaogpt-continuity` (source blob `da1f7795b092127c060a46b05833b77917ee58e5`) and reconciled current PRs and latest repository commits.
- `main` remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`.
- PR #481 remains draft/open/unmerged; its corrected rollback change is validated by all 12 exact-head PR workflows, including successful Windows native peer build and artifact `18347743798` (SHA-256 `f58b36dcccba793d3c42e7f40e9af2d1b78cab9b3e0f5f5b43353a8aac51e1a0`).
- PR #482 remains draft/open/unmerged and stacked on #481. Current corrected head `ca19504673434ad36f3ef7e73a66da8ac53ed45b`; no merge or deployment.
- Exact-head push validation refresh:
  - Mobile Chromium `53011005725`: success.
  - Quality gate `53011005734`: success.
  - Python CI `53011005816`: Python 3.12 and 3.13 jobs both in progress at latest poll.
  - Container qualification `53011006378`: Docker worker-image build and API/worker identity contract tests both in progress.
  - No PR-event workflows were returned for this exact head yet. Do not declare #482 fully qualified until required exact-head CI/container checks and PR checks complete.
- No code or live state changed in this polling step; no deployment, merge, or scheduled workflow interruption.
- Next: poll `53011005816` and `53011006378`, inspect any failed step logs, and confirm PR-event checks for `ca195046...`. Preserve both draft PRs and `main`.


## Continuity refresh — PR #482 pull-request validation regression — 2026-12-31T17:50Z

- Re-read the durable checkpoint from `ops/iaogpt-continuity`; source blob before this update: `e0db2eb30129efa76a2bbdef9f948bb213e734a5`.
- Live repository reconciliation: `main` remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`. PR #481 remains draft/open/unmerged and its corrected exact head `4cae1ec54aeac13f7d08ed25672609a2543f37d8` retains the 12 successful PR-event workflows documented above. PR #482 remains draft/open/unmerged, stacked on #481, corrected head `ca19504673434ad36f3ef7e73a66da8ac53ed45b`.
- PR #482 exact-head checks now observed:
  - Push mobile run `53011005725`: success.
  - Push quality run `53011005734`: success.
  - Push container qualification `53011006378`: success (Docker qualification and API contract jobs).
  - Push CI `53011005816`: Python 3.12 and 3.13 were still running at last poll.
  - Pull-request quality `53011011923`: success.
  - Pull-request persistent worker contract `53011012045`: success.
  - Pull-request mobile `53011011884`: failed in job `164140550990`, test `tests/browser/test_operator_identity_mobile.py::test_mobile_chromium_bootstrap_login_and_read_only_device_binding`, assertion at line 210: after login the primary-device binding button remained disabled. Job log confirms root identity registration and operator login succeeded before the failing gate assertion.
  - Pull-request CI `53011011875`: Python 3.12 and 3.13 full test suites still in progress at last poll.
  - Pull-request container qualification `53011012017`: success (Docker build and API contract jobs).
- PR #482 changes only `omega/self_evolution_runtime.py` and `tests/test_self_evolution_runtime.py`; the failed mobile test is outside its changed-file set. The UI gate in `web/operator-identity.js` enables primary-device binding only when the authenticated session authority is exactly `IDENTITY_BOUND_READ_ONLY`. The failing test currently asserts binding immediately after login without exercising the separate “Asociar sesión autenticada” action. Treat this as a test-flow/state-machine mismatch to investigate, not permission to weaken the authorization gate. Do not enable binding without the required authority.
- No changes to `main`, product source, activation policy, scheduled workflows, deployment or live runtime were made in this inspection. No workflow was rerun or cancelled.

### Next exact action

1. Poll PR-event CI run `53011011875` and push CI run `53011005816` to completion for exact head `ca195046...`.
2. Trace the operator identity state machine and test sequence around login, authenticated-session association and primary-device binding. Determine whether the test omitted the required association step or the UI/API authority transition is wrong. Preserve the authorization gate; fix only the proven defect on an isolated draft branch/commit.
3. Rerun the relevant mobile workflow and confirm all exact-head required PR checks. Keep PRs #481/#482 draft, preserve scheduled cycles, and leave `main` unchanged.


### CI poll — PR #482 exact head — 2026-12-31T17:51Z

- Push-triggered Python CI run `53011005816`: Python 3.12 and 3.13 both completed success.
- Pull-request Python CI run `53011011875`: Python 3.12 completed success; Python 3.13 remained in progress at this poll.
- The pull-request mobile failure `53011011884` remains unresolved as described above. No retry, merge, or deployment was initiated.
- Next: poll PR-event Python 3.13 to completion, then trace the mobile identity sequence without weakening its authority gate.


## Continuity refresh — PR #482 CI completion and PR #483 mobile gate correction — 2026-12-31T17:53Z

- Re-read this durable checkpoint from `ops/iaogpt-continuity`; source blob: `01e8f4efb89790853cb5a665bd96b8f2a1be5fc6`.
- Reconciled latest repository commit listing: `main` remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`; no merge/deployment.
- PR #482 exact head `ca19504673434ad36f3ef7e73a66da8ac53ed45b` remains draft/open/unmerged. Pull-request CI run `53011011875` has now completed successfully on Python 3.12 and 3.13; push CI `53011005816` also succeeded on both versions. Its PR-event mobile run `53011011884` remains failed due to the browser test attempting primary-device binding immediately after login, before the separate authenticated-session association action. Production UI correctly keeps binding disabled until authority is `IDENTITY_BOUND_READ_ONLY`; do not weaken this gate.
- Implemented a test-only follow-up on new branch `test/mobile-operator-association-gate-20261231`, commit `9488d01187a73ec1ed266e8752983cd1091b198c`. It updates only `tests/browser/test_operator_identity_mobile.py`: after login, the test explicitly clicks “Asociar sesión autenticada”, waits for “ASOCIACIÓN VERIFICADA”, then asserts device binding is enabled and proceeds. No production source or permissions were changed.
- Opened draft PR #483, stacked on PR #482: https://github.com/alejandrofrigo/IAO/pull/483. Exact head `9488d01187a73ec1ed266e8752983cd1091b198c`; base branch `fix/repair-infra-failure-classification-20261231` at `ca195046...`. PR #483 is not yet validated.
- Exact-head push runs for PR #483 are pending: CI `53011966463`, container qualification `53011965927`, quality `53011965965`, mobile browser `53011965964`. No PR-event runs were returned at first poll.
- No mainline code, Genesis Mesh protocol, identity authority, federation membership, scheduled cycles, or deployment changed. No merge, deploy, workflow cancellation, or paid service was used.

### Next exact action

1. Poll the four PR #483 push runs above; confirm whether the mobile test now follows the intended association state transition. If it fails, inspect logs and correct only the proven issue.
2. Verify exact-head PR-event workflows once GitHub reports them. Keep PRs #481, #482, and #483 draft/unmerged; keep `main` intact.
3. Resume Genesis Solo/P2P work from the existing continuity trail after this validation: optional/distributed discovery, explicit peer consent and signed first contact, durable encrypted replication and source-loss recovery. Do not claim public federation membership or remote durability without corresponding signed receipts and recovery tests.


## Resumption update — 2026-12-31T18:22Z — PR #483 mobile gate failure

### Live state
- Re-read this checkpoint from `ops/iaogpt-continuity`; source blob SHA `474d8ac0ca29bbd4d38ff4ff636548b2df8bd7ff`.
- Latest repository commit query confirms `main` remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`; no mainline change or merge.
- PR #481 and #482 remain draft/open/unmerged. PR #483 remains draft/open/unmerged at head `9488d01187a73ec1ed266e8752983cd1091b198c`, stacked on #482.

### PR #483 exact-head validation
- Push CI run [53011966463](https://github.com/alejandrofrigo/IAO/actions/runs/53011966463): success.
- Push container qualification [53011965927](https://github.com/alejandrofrigo/IAO/actions/runs/53011965927): success.
- Push quality gate [53011965965](https://github.com/alejandrofrigo/IAO/actions/runs/53011965965): success.
- Push mobile browser [53011965964](https://github.com/alejandrofrigo/IAO/actions/runs/53011965964): failure.
- PR-event CI [53011984949](https://github.com/alejandrofrigo/IAO/actions/runs/53011984949): success; container [53011984965](https://github.com/alejandrofrigo/IAO/actions/runs/53011984965): success; quality [53011984935](https://github.com/alejandrofrigo/IAO/actions/runs/53011984935): success; persistent-worker contract [53011984962](https://github.com/alejandrofrigo/IAO/actions/runs/53011984962): success; PR-event mobile [53011984982](https://github.com/alejandrofrigo/IAO/actions/runs/53011984982): failure.
- Both mobile logs fail at `tests/browser/test_operator_identity_mobile.py:215`: after successful root bootstrap and operator login, the “Asociar sesión autenticada” button is still disabled. Result: 1 failed, 4 passed.
- This disproves the previous PR #483 test-only assumption that session association should already be enabled immediately after login. Do not weaken the UI authorization gate. The observed mismatch is between the post-login session status returned by the API and the UI's required `UNBOUND_READ_ONLY` authority, or a missing prerequisite in the test/API session setup; exact API handler still needs tracing.
- Inspected `web/operator-identity.js`: `refreshSessionGates()` calls `GET /v1/operator/session/status`; it enables association only when the returned authority is exactly `UNBOUND_READ_ONLY`. It enables device binding only for `IDENTITY_BOUND_READ_ONLY`. The UI's `associateSession()` uses signed `POST /v1/operator/session/challenge` then `POST /v1/operator/session/bind`. The operator identity backend in `omega/operator_identity.py` persists one-time challenges and binds the exact bearer-session digest to the root identity. Login returns `OPERATOR_AUTHENTICATED_READ_ONLY` with no scopes. This is consistent with keeping login read-only.
- Source inspection has not yet identified the route handler that maps backend association state into `/session/status`; code search returned no route hits. No production changes made.

### Next exact action
1. Trace API route registration and the `GET /v1/operator/session/status` handler for exact head `9488d011...`; inspect its response before/after authenticated login and compare with UI gate contract. Identify whether handler mapping or test setup is defective.
2. Fix only the proven mismatch on an isolated draft branch. Preserve login as read-only and require explicit root-signed session association before device binding. Rerun both push and PR-event mobile workflows plus CI/container/quality.
3. Keep #481/#482/#483 draft/unmerged, `main` unchanged, and all scheduled cycles untouched. After mobile validation, resume Genesis Solo and P2P work: optional distributed discovery, signed first contact and consent, encrypted durable replication, and source-loss recovery. No federation or runtime production claims without corresponding evidence.

## Acceleration update — 2026-12-31T18:28Z

### Live state and parallel validation
- `main` remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`; no merge or deployment.
- PR #478 (Genesis Solo/identity symlink-ancestor hardening), head `1c26d144d03a46d21e7cd5b218fb586de9376685`, is draft/open/unmerged. All 12 exact-head PR workflows completed successfully, including CI, mobile browser, container qualification, quality, persistent worker, Termux, and peer distribution. This is a validated candidate, not yet integrated.
- PR #480 (GossipSub scoring contract), head `9730632539886e899e73e2ab1bc600f7cbacd1bf`, is draft/open/unmerged. All 11 exact-head PR workflows completed successfully, including the dedicated GossipSub scoring contract.
- PR #479 (research-backed Genesis Mesh architecture decisions), head `8e03056a4de3b9d2e01100affc04724b7872b4c0`, has Python CI, quality, mobile, container, package and other checks successful; its GitHub Execution Node workflow was cancelled. Do not call the complete run set green.
- PR #483 remains draft/open/unmerged at `9488d01187a73ec1ed266e8752983cd1091b198c`. Its exact-head PR mobile test fails because the session-association action is disabled immediately after login.

### PR #483 root cause traced; isolated fix PR #484
- Inspected `omega/service.py` and `omega/operator_identity.py` on `main`. `_route()` authenticates generic requests before dispatching `/v1/operator/session/status`, `/challenge`, and `/bind`. `_auth()` rejects any `operator:` bearer token unless `verify_authenticated_session()` is already true. This prevents an unbound but valid operator login from reaching the very routes needed to root-sign and establish that association. The authorization gate was therefore circular, not a stale browser test.
- New isolated branch `fix/operator-session-association-auth-gate-20261231` from `main`; draft PR #484: https://github.com/alejandrofrigo/IAO/pull/484.
- Exact head `59d2fcdf8b0d7b27eda39120ce21cd56c2a50091`. Changed only `omega/service.py` and `tests/test_service.py`.
- The API now permits pre-associated operator bearer sessions only on three routes: GET session status, POST session challenge, POST session bind. All other routes still require exact session association; regression tests assert unbound status, denial of `/v1/me`, root-signed exact-token binding, and rejection of token/subject mismatch.
- Source/test files were fetched back from the branch; service blob `e32004d3093d54a5dab545c5331edd3b9f6da20f`, test blob `cd91127b47738cd2a8824b5d3db92ae8fa1a3a68`.
- Push validation on exact head is running: CI `53016914502`, mobile `53016914527`, container qualification `53016914566`, quality gate `53016914564`. At last poll, mobile, both container jobs and quality were in progress; CI had not yet exposed jobs. No validation success is claimed yet.
- PR #484 remains draft/unmerged; no mainline change, merge, deployment, identity privilege expansion, or scheduled-workflow change.

### Next exact action
1. Poll all four PR #484 push runs and corresponding pull-request event runs. Inspect any failing job logs. The critical expected result is the mobile browser flow passing through `UNBOUND_READ_ONLY` → root-signed association → `IDENTITY_BOUND_READ_ONLY`, while `/v1/me` and device binding remain blocked until association is complete.
2. If exact-head checks pass, keep PR #484 draft pending user authorization; then rerun PR #483 mobile against the corrected base or close it as superseded only if its test-only change is no longer needed.
3. Continue validated Genesis Mesh work in parallel: PR #478 (local Genesis/identity path hardening), #480 (GossipSub scoring characterization), and #477 (owner content recovery after replica restart). Do not merge or deploy without explicit authorization.

## Follow-up acceleration — 2026-12-31T18:31Z

### PR #484 validation progress
- Exact head remains `59d2fcdf8b0d7b27eda39120ce21cd56c2a50091`.
- Push mobile browser `53016914527`: success; push quality gate `53016914564`: success. Push CI `53016914502` is pending and container qualification `53016914566` is in progress.
- PR-event mobile `53016945334`: success; PR-event quality `53016945311`: success; PR-event CI `53016945289`, container qualification `53016945249`, peer distribution `53016945248`, and ephemeral execution-node run `53016945269` remain in progress. Other completed PR-event checks include persistent worker, build supervisor, Pages build, onion validation, Termux qualification, portable peer package and autonomous self-review.
- No merge/deployment. Critical mobile path now passes in both push and PR-event validation, but full exact-head qualification is not complete.

### GossipSub scoring gap and draft remediation PR #485
- Inspected PR #480's passing characterization tests and pinned upstream py-libp2p `v0.8.3` source. IAOGPT's previous `GossipSub` constructor left all score weights at zero and all acceptance thresholds at negative infinity, so peer-score gates were permissive by default.
- Verified upstream `Pubsub` implementation calls `scorer.on_invalid_message(msg_forwarder, topic)` when a subscribed topic validator rejects a message. Verified `GossipSub` accepts an explicit `score_params` argument.
- Created branch `fix/gossipsub-invalid-message-score-gates-20261231` from PR #480 head `9730632539886e899e73e2ab1bc600f7cbacd1bf` and draft PR #485: https://github.com/alejandrofrigo/IAO/pull/485.
- Exact head `8cfbeb05af7fa646e44011c504675d5281153af9`; changes only `omega/federation_gossipsub.py` and `tests/test_federation_gossipsub_scoring.py`.
- Configures bounded/decaying P4 invalid-message penalties and explicit publish/gossip/graylist/PX thresholds. Tests the actual IAOGPT bus configuration and verifies progression from neutral to publish/gossip/PX rejection and graylisting after repeated invalid topic messages.
- Other scoring dimensions (delivery rewards, global behavior penalties and IP-colocation) remain disabled pending separate qualification; no score grants or revokes federation membership/capabilities.
- PR #485 remains draft. Push CI `53017269996`, mobile `53017269906`, container `53017269917`, quality `53017269990`; PR-event CI `53017286513`, mobile `53017286450`, container `53017286556`, quality `53017286483`; all except persistent-worker PR check are queued/in progress. No test success claimed yet.

### Next exact action
1. Finish exact-head push and PR-event validation for #484 and #485; inspect all failures, especially py-libp2p scoring contract and API identity session tests.
2. Keep #484 and #485 draft/unmerged. Once #484 passes all required checks, use it as the corrected API base for the #483 browser test and rerun the mobile flow without weakening the authorization gate.
3. Continue parallel validation of #477, #478 and #480. Preserve `main`, scheduled cycles, and all deployment settings.

## Exact-head test results — 2026-12-31T18:34Z

### PR #484 — identity association gate
- Exact head `59d2fcdf8b0d7b27eda39120ce21cd56c2a50091` remains unchanged.
- Push mobile `53016914527`, quality `53016914564`, and container qualification `53016914566`: all success. Push Python CI `53016914502` remains in progress on Python 3.12 and 3.13.
- PR-event mobile `53016945334`, quality `53016945311`, container `53016945249`, Python CI `53016945289`, execution node `53016945269`, build supervisor `53016945378`, Pages `53016945300`, persistent worker `53016945276`, onion `53016945315`, Termux `53016945345`, portable package `53016945404`, and autonomous self-review `53016945265`: all success.
- PR-event peer distribution `53016945248`: test job success; Windows native peer build still in progress; publish jobs skipped. Do not call the full run complete yet.
- The mobile identity flow has passed in both push and PR-event contexts. Keep #484 draft/unmerged until remaining CI and Windows build finish.

### PR #485 — GossipSub score gates
- The workflow-filter correction changed the exact head from `8cfbeb05af7fa646e44011c504675d5281153af9` to `ea52657db1df262338f0efe479f024166e6448fe`; the former head's validation is superseded.
- Dedicated GossipSub scoring contract passed on both exact-head events: push run `53017477491`, PR-event run `53017489888`. Each job executed the pinned py-libp2p 0.8.3 contract; push log confirms `7 passed`, lint and compile passed.
- Mobile browser passed on push `53017477598` and PR-event `53017489689`.
- Push quality `53017477542` and container `53017477497` remain in progress; push CI `53017477597` pending. PR quality `53017489824` and container `53017489775` remain in progress; PR CI `53017489831` pending. Persistent-worker PR run `53017489778` passed.
- The dedicated workflow's branch filter now uses all branches with narrow file-path filters, so stacked follow-up PRs also execute the scoring contract. PR #485 remains draft/unmerged.

### PR #477 — replica restart recovery evidence
- Existing exact-head PR workflows all completed successfully, including shared Rust edge-core run `52989461483` and peer distribution run `52989461396`.
- Shared edge-core log confirms `tests/two_peer_replica_recovery.rs` ran and passed (1 test, 0 failures), with other Rust edge-core test groups also passing. This is a same-process/loopback two-swarm test; it does not establish public Internet replication, independent persistent operators, or production durability.

### Next exact action
1. Finish #484 push Python CI and Windows peer build; if successful, preserve #484 as draft for user review.
2. Finish #485 push/PR quality, CI and container checks; inspect any failures. Its dedicated scoring contract and mobile checks already pass on both events.
3. Continue from #477's loopback recovery test toward independent-runtime durability only through explicit signed receipts and source-loss retrieval evidence. Preserve `main` and scheduled workflows.

## Acceleration update — 2026-12-31T18:45Z — identity/GossipSub validation and replication storage hardening

### Live reconciliation
- Verified main remains e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36; no merge or deployment was performed.
- Re-read this checkpoint from ops/iaogpt-continuity; source blob SHA 8da24c49bb3b7f599b0f82b8abcd6fddae54e320.
- Existing scheduled/main workflows were not modified.

### Completed exact-head validation
- PR #484 head 59d2fcdf8b0d7b27eda39120ce21cd56c2a50091: all 4 push workflows and all 13 pull-request workflows completed successfully, including identity mobile, CI, container, quality, peer distribution and execution-node checks. Draft/open/unmerged.
- PR #485 head ea52657db1df262338f0efe479f024166e6448fe: all 5 push workflows and all 6 pull-request workflows completed successfully, including dedicated GossipSub scoring contract on both events. Draft/open/unmerged.
- PR #478 head 1c26d144d03a46d21e7cd5b218fb586de9376685: all 12 pull-request workflows completed successfully. Draft/open/unmerged.
- PR #480 head 9730632539886e899e73e2ab1bc600f7cbacd1bf: all 11 pull-request workflows completed successfully. Draft/open/unmerged.
- These results qualify code and tests at exact commits; they do not establish public federation operation or production deployment.

### New isolated storage hardening PR #486
- Created draft PR: https://github.com/alejandrofrigo/IAO/pull/486
- Branch: fix/replication-journal-private-state-20261231
- Latest head: ef43564eae54ffc265d12da5d1be04e546348dcb; base is unchanged main.
- Changed only omega/federation_replication.py and tests/test_federation_replication.py.
- The replication inbox may contain decrypted application payloads. The patch rejects symlink ancestors and non-regular DB targets, enforces owner-only 0600 permissions on the SQLite DB and live WAL/SHM files, and re-applies permissions on reopen.
- Added regression tests for private permissions after creation/reopen and rejection of symlinked parent/database paths.
- Files fetched back from GitHub after write: source blob 37d88ba51e7eeedd6cfc1e0fba79151e2d77a7bf; test blob f9a5bcd51c03be6ba2b722c2e5898a3e52edf29e.
- Exact-head push/PR workflow runs had not yet appeared for the final commit at the time of this update. Earlier pre-correction head 0629f1604d7c0185a1082cf6904cfeccf37ec97a had started runs 53018890380, 53018890391, 53018890364, 53018890365 and PR runs 53018896508, 53018896527, 53018896489, 53018896528, 53018896509, 53018896491, 53018896564, 53018896479, 53018896529, 53018896520, 53018896442, 53018896441, 53018896435. These runs are superseded by the final commit and must not be counted as its validation.
- No merge, deployment, runtime activation, or scheduled-workflow changes.

### Next exact action
1. Poll push and pull-request checks for final PR #486 head ef43564eae54ffc265d12da5d1be04e546348dcb; inspect any failures and fix only evidence-backed defects.
2. Keep #484, #485, #478, #480 and #486 draft/unmerged pending explicit user authorization.
3. Continue strengthening Genesis Solo and federation data paths without turning discovery into membership or test-only loopback into public-network evidence.

## PR #486 validation refresh — 2026-12-31T18:43Z

- Final tested head remains ef43564eae54ffc265d12da5d1be04e546348dcb.
- Pull-request mobile Chromium identity flow run 53018941896 completed successfully.
- Push quality run 53018935909 and container run 53018935892 were still in progress; push CI 53018935886 and mobile 53018935887 were pending.
- Pull-request quality run 53018941893 and container run 53018942010 were still in progress; PR CI 53018942087, peer distribution 53018941892, and GitHub Execution Node 53018941904 were pending.
- Other completed PR checks at this exact head: onion qualification 53018941928, Pages build 53018942132, persistent worker 53018941934, autonomous self-review 53018942018, Termux qualification 53018941937, portable peer package 53018941912. Public P2P discovery evidence run 53018941932 was still in progress.
- The public discovery workflow is an ephemeral GitHub Actions observation only. It is not a persistent runtime or proof of public federation membership.
- No completed CI/quality/container conclusion is claimed for PR #486 yet. Keep it draft and do not merge.


## Resume verification — 2026-12-31 — PR #486 exact-head refresh

- Re-read the durable checkpoint from `ops/iaogpt-continuity`; current file blob before this append: `7cc185cf4bbe8a11b328daf49313527b69e47a3d`. Live `main` remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`; no mainline commit or deployment was made.
- PR #486 remains draft/open/unmerged at `ef43564eae54ffc265d12da5d1be04e546348dcb`. It changes only `omega/federation_replication.py` and `tests/test_federation_replication.py`.
- Exact-head checks now observed:
  - Push quality `53018935909`: success.
  - Push container `53018935892`: success (Docker build and API contract tests).
  - Push Python CI `53018935886`: Python 3.12 and 3.13 still in progress.
  - Push mobile `53018935887`: in progress.
  - PR quality `53018941893`: success.
  - PR container `53018942010`: success (Docker build and API contract tests).
  - PR Python CI `53018942087`: Python 3.13 success; Python 3.12 in progress.
  - PR mobile `53018941896`: success.
  - PR public P2P discovery `53018941932`: success, but ephemeral discovery evidence only.
  - PR execution node `53018941904`: in progress; peer distribution `53018941892`: pending/no jobs exposed yet.
  - PR autonomous self-review `53018942018`, portable package `53018941912`, Termux `53018941937`, persistent-worker contract `53018941934`, onion validation `53018941928`, Pages build `53018942132`: completed successfully; deployment/publish steps were skipped where shown.
- The PR #486 exact-head check set is not yet fully complete. Do not mark all checks green or merge.
- Separate P2P qualification already present in open PR #476 is a successful three-host loopback test of Circuit Relay v2 → DCUtR direct upgrade and signed `federation.message` receipt (run `52981672092`, artifact `18337245574`). Its scope is loopback only; it does not prove public NAT reachability or a persistent global mesh.
- PR #477's recovery test is likewise loopback/same-process evidence, not independent public-network durable replication. Preserve these scope distinctions.

### Next exact action
1. Poll the remaining exact-head #486 Python 3.12/3.13, mobile, execution-node and peer-distribution checks; inspect job logs/artifacts for any failure or false-positive scope. Keep #486 draft.
2. Inspect and integrate the smallest runtime vertical slice connecting the already-existing sovereign peer admission/message protocol, native DCUtR transport, and opt-in replication worker. Add tests proving consent-gated message/replication path and restart/source-loss behavior; do not claim global production until real external reachability and persistent operation are evidenced.
3. Preserve all main/scheduled workflows; no merge, deployment, paid service, Cloudflare dependency, or external resource enrollment without explicit authorization.


## Resume update — 2026-12-31T18:48Z — replication runtime wiring and PR #486

### Live validation refresh
- Live `main` remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`; PR #486 remains draft/open/unmerged at exact head `ef43564eae54ffc265d12da5d1be04e546348dcb`.
- PR #486 push Python CI run [53018935886](https://github.com/alejandrofrigo/IAO/actions/runs/53018935886): Python 3.12 and 3.13 both completed successfully.
- PR #486 push mobile run [53018935887](https://github.com/alejandrofrigo/IAO/actions/runs/53018935887): success.
- PR #486 PR-event Python CI [53018942087](https://github.com/alejandrofrigo/IAO/actions/runs/53018942087): Python 3.12 and 3.13 both success.
- PR #486 PR-event execution node [53018941904](https://github.com/alejandrofrigo/IAO/actions/runs/53018941904): completed successfully, including unit/security suite, supervised runtime/recovery exercise and API/worker image builds. This is an ephemeral GitHub Actions execution, not a persistent public peer.
- PR #486 PR-event public discovery [53018941932](https://github.com/alejandrofrigo/IAO/actions/runs/53018941932): success; discovery evidence only.
- PR #486 peer distribution [53018941892](https://github.com/alejandrofrigo/IAO/actions/runs/53018941892): test job success; native Windows persistent-peer build was still in progress at 18:48Z; Termux publishing skipped. Full peer-distribution workflow is not yet complete.
- Together with previously recorded exact-head quality, container, mobile, onion, Pages, persistent-worker, portable package, Termux qualification and autonomous self-review results, the only known outstanding PR #486 job is the Windows native peer build. Keep #486 draft/unmerged until it completes and the exact-head check set is reconciled.

### Runtime integration source inspection
- Re-inspected `tools/iao_libp2p_federation_node.py` on `main`. Contrary to the earlier narrow grep of only the individual protocol modules, the persistent node entrypoint already wires the complete vertical path:
  - creates the local `SovereignPeerLedger`, persistent `ReplicationJournal`, Ed25519 application identity and X25519 encryption identity;
  - adds `federation.replication` only under local federation consent;
  - creates the authenticated Noise-protected libp2p host and attaches optional AutoNAT/Relay v2/DCUtR services;
  - registers sovereign admission/message protocol and the E2E replication protocol on the same host;
  - each cycle selects discovered peers that passed signed identity verification and negotiated the replication capability, queues encrypted heartbeats only after bilateral admission, and invokes `run_replication_transport_cycle` to verify remote Ed25519 acknowledgements and persist signed receipts;
  - separately runs edge-shard replication and source-loss recovery when their distinct local opt-ins are enabled.
- Relevant source ranges: startup and protocol registration lines 354–386, 411–412, 482–505, 535–580; consent-filtered peer selection and transport cycle lines 1659–1743; status report lines 2205–2215.
- `omega/federation_replication_transport.py` implements the signed E2E transport and `tests/test_federation_replication_transport.py` tests queue/receipt persistence, inbound decryption/storage and retry behavior. These are source and test evidence, not proof that an external persistent peer is currently connected.
- The previous “integrate the smallest vertical slice” action is therefore superseded as a source-wiring task: the integration is already present on `main`. The remaining work is runtime qualification and correcting any demonstrated failure, not duplicating this path.

### Next exact action
1. Poll the Windows native persistent-peer build in run [53018941892](https://github.com/alejandrofrigo/IAO/actions/runs/53018941892); inspect logs/artifacts if it fails and reconcile every exact-head PR #486 check.
2. Inspect the execution-node and peer-distribution artifacts for actual runtime stage metrics. Preserve the distinction between test-runner execution, discovered/reachable peers, signed bilateral admission, signed application messages, durable remote receipts and successful source-loss recovery.
3. Continue from any concrete runtime defect exposed by those artifacts. Keep all proposals draft/unmerged, preserve `main` and scheduled cycles, and do not deploy or claim global federation without real persistent P2P evidence.


## Resume update — 2026-12-31T18:55Z — PR #486 complete; public first-contact path still absent

### Exact-head validation reconciliation
- Live main remains `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`; no merge or deployment occurred.
- PR #486 remains draft/open/unmerged at `ef43564eae54ffc265d12da5d1be04e546348dcb`.
- GitHub exact-head check-runs API reports 27 checks, all completed. All test/build/quality checks are successful. `publish`, `publish-termux`, persistent deployment, OCI publication and Pages deploy jobs are skipped by design; no release/deployment is claimed.
- Peer distribution run [53018941892](https://github.com/alejandrofrigo/IAO/actions/runs/53018941892): test and native Windows peer build both success; publish jobs skipped. Windows artifact [18351543404](https://api.github.com/repos/alejandrofrigo/IAO/actions/artifacts/18351543404), SHA-256 `f148bb60c41998783b41faf4a16685ad91e4fac0ae40688435decbd8dce24005`, valid PE executable header.
- Execution-node run [53018941904](https://github.com/alejandrofrigo/IAO/actions/runs/53018941904), artifact [18352990692](https://api.github.com/repos/alejandrofrigo/IAO/actions/artifacts/18352990692): 23/23 local runtime checks passed, crash recovery and local SQLite restore/audit-chain verification passed. Artifact MANIFEST SHA-256 entries all matched. The report explicitly identifies an ephemeral GitHub runner, no inbound public endpoint, no Tor service and no external peer enrollment. Runtime log reports zero discovered candidates, zero dial attempts and zero admissions.
- Public discovery run [53018941932](https://github.com/alejandrofrigo/IAO/actions/runs/53018941932), artifact [18352226244](https://api.github.com/repos/alejandrofrigo/IAO/actions/artifacts/18352226244): `BOOTSTRAP_UNAVAILABLE`, `NO_PEER_PATH`, zero bootstrappers, zero DHT routing peers, zero authenticated connections, zero federation admissions, zero capabilities, AutoNAT UNKNOWN. This is a genuine negative observation, not a successful federation cycle.
- Sovereign-cycle artifact [18352730179](https://api.github.com/repos/alejandrofrigo/IAO/actions/artifacts/18352730179): network execution skipped because persistent peer runtime is not attested; admitted=0, attempted=0, durable replication=false, source-loss recovery=false; proposal quarantined. No global-mesh claim.

### Root cause established from source
- `scripts/p2p_public_discovery_smoke.py` calls `discover_sync(timeout=..., enable_nat_traversal=True)` without a bootstrap argument.
- `omega/libp2p_discovery.py` deliberately has an empty `DEFAULT_BOOTSTRAP`; it only proceeds to KadDHT after connecting either a previously persisted peer or a caller-supplied first-contact address. With neither, it reports `NO_PEER_PATH` and `BOOTSTRAP_UNAVAILABLE`.
- This preserves zero bundled bootstrap dependencies but leaves the clean-node public discovery workflow with no first-contact mechanism. It is the next functional defect to address: add/qualify a decentralized, replaceable first-contact path (prefer native Mainline DHT integration already under draft PRs #453–#461), then bind transport IDs to canonical Ed25519 identity and preserve bilateral consent. Do not hard-code one indispensable directory or operator.
- PR #453's Iroh/Mainline sidecar has local three-node testnet evidence but no publicly reachable address-index service; PR #456's service binary runs locally on UDP but no public announcement/reachability is proven. PR #459 adds transport identity binding in its separate stacked branch; #461 is a multiplatform build proposal. All remain draft proposals and are not integrated into main.

### Next exact action
1. Inspect the full #453–#461 dependency graph and exact-head checks; identify the smallest self-contained Mainline first-contact implementation that can use the open DHT without requiring a permanently trusted address-index operator.
2. Test discovery from a clean state with no preconfigured peer, verify returned signed transport records, then test binding to the canonical IAOGPT identity. Keep discovery separate from consent/admission and do not grant capabilities on connectivity.
3. Keep all work draft/unmerged, preserve scheduled workflows, and do not deploy or publish. Report a percentage only when a new functional capability is actually verified.


## Resumption update — 2026-12-31T19:00Z — first-contact smoke input made executable

### Live reconciliation
- Live `main` HEAD verified as `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36` from the latest commit listing.
- The checkpoint file was fetched from `ops/iaogpt-continuity` before this append. Existing historical notes are retained.
- No merge, deployment, publishing, paid service, or change to scheduled main workflows was performed.

### New draft PR #487
- PR: https://github.com/alejandrofrigo/IAO/pull/487
- Branch: `fix/public-discovery-smoke-first-contact-20261231`
- Exact head: `24f26ee095e070314bc00627463923fa2d7e5136`
- Base: `main` at `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`
- Changed files:
  - `scripts/p2p_public_discovery_smoke.py`
  - `tests/test_p2p_public_discovery_smoke.py`
- The smoke harness now accepts up to eight replaceable first-contact multiaddrs through repeated `--bootstrap` flags or `IAO_LIBP2P_BOOTSTRAP`, deduplicates them, and records only whether routes were configured (not their values).
- Regression tests cover empty first-contact configuration, environment/CLI combination, deduplication and bounds.
- The existing zero-default-bootstrap policy is preserved. Discovery still does not grant membership or capabilities.
- This removes a test-harness gap; it does not yet create autonomous first-contact discovery or prove public reachability.

### Exact-head validation started
- Push IAO CI: run [53021112285](https://github.com/alejandrofrigo/IAO/actions/runs/53021112285), pending at inspection.
- Push mobile browser integration: run [53021112239](https://github.com/alejandrofrigo/IAO/actions/runs/53021112239), in progress at inspection.
- Push container qualification: run [53021112240](https://github.com/alejandrofrigo/IAO/actions/runs/53021112240), pending at inspection.
- Push quality gate: run [53021112256](https://github.com/alejandrofrigo/IAO/actions/runs/53021112256), pending at inspection.
- No PR-event runs were visible at the first poll. Recheck the exact head before reporting validation complete.

### Next exact action
1. Refresh all #487 exact-head push and PR checks; inspect any failure and fix only demonstrated defects.
2. Continue the actual first-contact path: inspect the Mainline/Iroh #453/#456 client/index pairing and design a decentralized way for a clean node to discover multiple replaceable address-index candidates without bundling a single operator or relying on a centrally controlled list.
3. Validate public announcement and lookup from separate network environments when an existing authorized environment can do so; do not deploy or enroll a paid/external service without explicit authorization.
4. Keep #487 draft/unmerged and preserve main/scheduled workflows.


### Validation refresh — exact PR #487 head `24f26ee095e070314bc00627463923fa2d7e5136`
- Push runs remain active/queued: CI [53021112285] pending; mobile [53021112239] in progress; container [53021112240] queued; quality [53021112256] in progress.
- PR-event runs are now present: Pages [53021127707] queued; persistent worker [53021127768] in progress; container [53021127804] queued; autonomous self-review [53021127857] in progress; portable peer package [53021127760] in progress; quality [53021127833] queued; CI [53021127791] in progress; execution node [53021127684] in progress; persistent onion [53021127697] in progress; mobile [53021127762] in progress; public P2P discovery evidence [53021127744] in progress.
- No exact-head validation is complete yet. No success is claimed. The public discovery run must be inspected for actual first-contact route counts and connection outcomes, not just workflow conclusion.


## IAOGPT resume — 2026-12-31T19:02Z — public discovery artifact and self-hosted Mainline index

### Live reconciliation
- Re-read this checkpoint from ops/iaogpt-continuity; source blob before this append: e767e5d19d8f3fe9aeba9154e3c197cfab34c87b.
- Latest commits query confirms main remains e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36.
- No merge, deployment, release, paid resource, or scheduled-workflow change was performed.

### PR #487 — actual public discovery result
- PR #487 exact head: 24f26ee095e070314bc00627463923fa2d7e5136; remains draft/open/unmerged.
- Mobile run https://github.com/alejandrofrigo/IAO/actions/runs/53021112239 and quality run https://github.com/alejandrofrigo/IAO/actions/runs/53021112256 succeeded on push.
- PR-event quality 53021127833, mobile 53021127762, Pages 53021127707, persistent worker 53021127768, portable peer package 53021127760, onion qualification 53021127697, and autonomous self-review 53021127857 succeeded. CI 53021127791, container 53021127804, and execution node 53021127684 were still running at inspection. Push CI 53021112285 and container 53021112240 were also still running.
- Public discovery run https://github.com/alejandrofrigo/IAO/actions/runs/53021127744 completed its job successfully, but artifact 18352893110 proves the observation was negative: BOOTSTRAP_UNAVAILABLE, NO_PEER_PATH, configured_first_contact_routes=0, connected_bootstrappers=0, routing_peers_discovered=0, authenticated_connections=0, federation_admitted_peers=0. NAT traversal had zero candidates and AutoNAT UNKNOWN. Manifest SHA-256 a9de9fde69c4fda14f02a9a9fdca1306165323c56ea150d5a24500248e6d49e9.
- Sovereign cycle artifact 18353037529 says SKIPPED_EPHEMERAL_RUNTIME, admitted=0, attempted=0, durable_replication_verified=false, source_loss_recovery_verified=false. No federation capability was gained by #487. Its route-input code path was not exercised because the workflow provided no route values.

### New architecture defect and correction PR #488
- Inspection of #453/#456/#457 revealed the native Iroh Mainline client still calls AddrIndex::builder(dht), but only discovers an address-index service if one is already announced in the Mainline DHT. #456 builds a standalone service but does not make ordinary native peers contribute one.
- PR #488: https://github.com/alejandrofrigo/IAO/pull/488
- Branch: feat/iroh-self-hosted-mainline-index-20261231
- Base: feat/iroh-mainline-signed-address-records-20261229 at #457 head 24848d587d4da87868646f7e34d157a2114b22a8; PR intentionally stacked on #457, not main.
- Exact head: 628aaeb86f3a322244a1cc327f5982080df2de6b.
- Changed paths: native/iroh-mainline/src/main.rs and native/iroh-mainline/Cargo.toml.
- Runtime now starts a configurable Mainline DHT server (default UDP 60125), attaches the replaceable udp-addr-index service to the same DHT instance, then builds its AddrIndex publisher/resolver. Every participating native peer can contribute an independently operated index service; no fixed operator or curated directory is introduced. Startup IPC reports the role/port. Signed BEP44 address record publication and separate membership/consent checks are retained.
- Added port validation tests and explicit runtime dependency. Both changed files were fetched back and checked for the new service attachment and dependency.
- No Rust toolchain is available in the current execution container. Native Rust workflow in the existing branch is configured for pull_request and push to main; no exact-head #488 native workflow run was visible at initial poll. Generic push checks were queued/running, but they are not a substitute for native Rust format/test/Clippy/build. Must obtain and inspect exact-head native qualification before treating #488 as validated.
- This is an implementation proposal, not verified public discovery. Public UDP reachability, Mainline DHT bootstrap, multi-provider discovery, public Iroh connection and IAOGPT identity/admission still require separate evidence.

### Next exact action
1. Trigger or otherwise obtain the native Rust 1.91 workflow for exact #488 head; inspect format, tests, Clippy, release build and artifact. Fix any concrete failures.
2. Extend the local Mainline integration test to exercise the production startup path where the same DHT instance both hosts the replaceable index service and publishes/resolves endpoint records; verify a second DHT client discovers the index and resolves a signed address.
3. Only after local same-instance test passes, run public DHT discovery from a clean node. Keep #488 draft and all branches unmerged; preserve main and scheduled workflows.


### Validation follow-up — PR #487 and PR #488 exact heads
- PR #487 pull-request checks now all completed successfully, including CI run 53021127791, container 53021127804, execution node 53021127684, public discovery evidence 53021127744, quality 53021127833 and mobile 53021127762. These workflow conclusions do not override the artifact's zero-peer observation recorded above. Push CI 53021112285 and container 53021112240 were still in progress at the latest poll.
- PR #488 source file fetched back at blob 88c9c5c8ff29f78e3b178553a87457819a15e20d; Cargo.toml fetched back at blob 75d0494559aa4df9a5216a5a74db6b8a72db64d0. A branch-only update added the new feature branch to the native workflow's push branch filter; resulting latest branch head is 92c1bdd77f6e0b8cdbfc8de6ef9b3aa2d0df7f3a. No native workflow run was created for that head because the native workflow file is not present on the repository default branch; the branch-local workflow change alone cannot establish its own default-branch event eligibility. Do not claim Rust validation.
- Generic PR #488 push checks on preceding head 628aaeb86f3a322244a1cc327f5982080df2de6b: persistent worker succeeded; CI, quality and container were still running at latest poll; mobile failed. Failure log from run 53021447566 shows pre-existing mobile invitation state issue: identity and signed consent exist, but IndexedDB `invitation-state` is null in `test_mobile_new_chat_signs_limited_basic_consent_and_starts_onboarding` (tests/browser/test_federation_invitation_mobile.py:316). This is outside the native Mainline change; do not mislabel it as a Rust failure. Exact latest #488 head 92c1bdd77f6e0b8cdbfc8de6ef9b3aa2d0df7f3a still lacks a native Rust test run.
- Keep PR #488 draft/unmerged. The next technical validation must run the Rust 1.91 native workflow against the exact latest head using an eligible workflow execution path, then inspect the local same-DHT server/client integration before any public-network claim.


## Integration update — 2026-12-31T19:15Z — six verified PRs merged; ongoing CI preserved

### Live mainline state
- Re-read checkpoint from ops/iaogpt-continuity; prior blob 8931be87abbe989dca4e6cf1155e5fee38d00f0b.
- Live main HEAD after integration: fa7d75879432a84514c899d64e60600d3cba8732.
- The user explicitly requested integrating/activating IAOGPT components, PRs and processes. Six PRs with completed exact-head checks were marked ready and squash-merged; no deployment or external service provisioning was performed.

### Merged into main (exact PR head checks were completed; skipped publication/deployment jobs remain skipped)
- PR #478 Genesis Solo and identity symlink-ancestor hardening — head 1c26d144d03a46d21e7cd5b218fb586de9376685; merge commit 04e0c2f4ee978958a041a1c00d667bca7e285b8b; 21 success, 5 skipped.
- PR #484 operator session association auth gate — head 59d2fcdf8b0d7b27eda39120ce21cd56c2a50091; merge commit 3a77c6e2eb3423ab6c160bcf63b6551e1b61c215; 22 success, 5 skipped.
- PR #486 private durable replication journal storage — head ef43564eae54ffc265d12da5d1be04e546348dcb; merge commit 6697499ffdcca899569614787d3af8ead9ff782b; 22 success, 5 skipped.
- PR #476 native DCUtR relay-to-direct loopback test — head f9a1521f2638cd6a060fa9059c603f2895bb9286; merge commit 69582824652a2fd9cf45cdafbdd6d14d59c5d132; 20 success, 3 skipped.
- PR #477 owner content recovery after replica restart loopback test — head 691805b7568bea97072e30fecb11b2dd7d4bd87c; merge commit 0991046ddea113fdf885a85ece22c8340e6379a9; 26 success, 5 skipped.
- PR #487 configurable, replaceable first-contact route input and tests — head 24f26ee095e070314bc00627463923fa2d7e5136; merge commit fa7d75879432a84514c899d64e60600d3cba8732; all PR checks completed success (22 checks; deployment/publication intentionally skipped). The associated public discovery artifact still reported zero configured routes and zero peers; merge of the harness input is not public discovery proof.
- No production release or deploy was triggered. Main push checks after the merges are queued/pending (CI, quality, container, mobile, native P2P/Tor, peer binaries, shared Rust core, accreditation and Pages); these runs are tracked, not cancelled by this work.

### Remaining integration work and blockers
- PR #480 GossipSub scoring contract: exact-head run has Python 3.12/3.13 success; four previously cancelled checks are being rerun. API contract is queued; validation and mobile are in progress; docker job is still cancelled and cannot yet be retried while its workflow run is active. Do not merge #480 until every required check is complete and successful.
- PR #485 bounded GossipSub invalid-message scoring gates is stacked on #480. It has 15 successful checks on its head but must be retargeted/revalidated after #480 merges; do not merge out of dependency order.
- PR #488 self-hosted Mainline address index is stacked on #457 and is not ready. Its Rust 1.91 workflow exposed only cargo-fmt formatting differences (import order and a multiline assertion), not a compile/runtime result. Both formatting issues were corrected in commit 9aacf305761096a0dd25ad6c734ee42f311d7046; exact-head native Rust and other checks are now queued/pending. Must inspect them before merge.
- Mainline chain #451–#461 remains stacked and is not safe for bulk merge: #451 has a mobile failure plus cancelled checks; #454 has a mobile failure and cancelled checks; #456 is dirty; #457 has mobile failures/cancellations; #460 has mobile failures. #453 has 15/15 success, #459 has 22/22 success, #458 has 14 success plus cancellations, #461 has 16 success plus one cancellation. Their dependency chain must be repaired/rebased and retested as a vertical slice; do not bypass failing mobile or conflict checks.
- The #487 discovery evidence artifact [18352893110](https://api.github.com/repos/alejandrofrigo/IAO/actions/artifacts/18352893110) still records BOOTSTRAP_UNAVAILABLE / NO_PEER_PATH, zero configured routes, zero bootstrappers, zero routing peers, zero authenticated connections and zero admitted peers. The sovereign-cycle artifact [18353037529](https://api.github.com/repos/alejandrofrigo/IAO/actions/artifacts/18353037529) records SKIPPED_EPHEMERAL_RUNTIME and no durable remote replication or source-loss recovery.
- No evidence yet of a continuously running public federation, public Mainline reachability, or independent persistent replicas. Do not claim these as activated.

### Next exact actions
1. Poll main post-merge workflows and the #480 reruns; retry the remaining cancelled docker job once its run is terminal. Merge #480 only if exact-head required checks all pass, then retarget #485 to main and revalidate before merging.
2. Poll #488 exact head 9aacf305761096a0dd25ad6c734ee42f311d7046; inspect native Rust format/test/Clippy/build, then add the local same-DHT index server/client integration test before treating it as complete.
3. Repair the Iroh/Mainline dependency chain in order, resolving the real mobile failures and dirty merge bases; only merge a vertical slice after exact-head checks pass.
4. Keep all existing scheduled workflows running. Do not publish/deploy paid infrastructure or claim global federation without public peer and durable replication evidence.


### Activation / validation refresh — 2026-12-31T19:18Z
- PR #487 was marked ready and squash-merged after its exact-head checks completed successfully. Merge commit fa7d75879432a84514c899d64e60600d3cba8732. Its public discovery artifact remains a negative observation as documented above.
- Live main after all six merges remains fa7d75879432a84514c899d64e60600d3cba8732 at this refresh. Post-merge push runs 53021870271 (CI), 53021870332 (quality), 53021870309 (mobile), 53021870422 (container), and 53021870298 (public P2P discovery) are pending/in progress. Run 53021870312 (merged PR accreditation) is cancelled; record this and inspect/recover its intended behavior after the active main checks settle. Pages run 53021870349 is pending. Do not infer post-merge success yet.
- Existing scheduled workflows are still producing scheduled runs. Recent schedule observations include public chat availability run 53015531177 success, public P2P discovery run 53011891719 success, recurring external replica availability/retention audit run 52989568737 success, sovereign invariant guard run 52916234893 success, and GitHub-stage maintenance review run 52922680979 success. These were run against the prior main SHA e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36; they prove scheduled workflows were active, not that a public federation was live.
- PR #480 rerun: Python 3.12/3.13 success; mobile and validation are now in progress; API contract is queued; docker-build remains cancelled and its rerun is currently blocked because its workflow run has other jobs active. Do not merge until docker is rerun and all required checks complete.
- PR #488 exact latest head is 9aacf305761096a0dd25ad6c734ee42f311d7046. The first native Rust failure was specifically cargo fmt --check (import ordering and assertion wrapping), not a compile/runtime failure. Corrected both formatting differences and pushed the new head. Native workflow push run 53021894720 and PR run 53021901108 are queued; the exact-head Rust 1.91 job is now in progress/queued in the check-runs API. No Rust compile, Clippy, test, or release-build success is claimed yet.
- PR #451–#461 dependency chain remains blocked by specific mobile failures and dirty bases; the checkpoint above records the per-PR state. No bulk merge or bypass was attempted.
- No workflow was intentionally cancelled by this work; all observed schedule runs continue on their configured cadence. No deployment, release, paid hosting or central service was activated.


## Deployment resumption — 2026-12-31T19:05Z — external persistent target still absent

### Live reconciliation
- Live default branch `main` HEAD: `fa7d75879432a84514c899d64e60600d3cba8732` (confirmed by repository commit search and current Actions runs).
- Six integration merges recorded above remain the latest mainline changes. Main post-merge CI/quality/mobile/container/public-discovery workflows are still active or completed; do not infer runtime deployment from them.
- PR #488 remains draft/open, head `9aacf305761096a0dd25ad6c734ee42f311d7046`, stacked on #457. Native Rust run [53021901108](https://github.com/alejandrofrigo/IAO/actions/runs/53021901108) failed; mobile run [53021901167](https://github.com/alejandrofrigo/IAO/actions/runs/53021901167) failed; quality [53021901123](https://github.com/alejandrofrigo/IAO/actions/runs/53021901123) succeeded. Other CI/container jobs were still active. No merge or deployment.

### Persistent external deployment evidence
- Historical deployment workflow [52869316436](https://github.com/alejandrofrigo/IAO/actions/runs/52869316436), workflow path `.github/workflows/iaogpt-persistent-onion-deploy.yml`, ran against old SHA `e1cd029f5d90ef81aa2fd36ac9821ecb804a8b36`.
- Build/publish OCI job [163670550758] succeeded; deploy job [163672189101] concluded success only because it wrote an explicit blocked summary and exited after `BLOCKED_PERSISTENT_PEER_HOST_NOT_CONFIGURED`.
- Deploy job log shows empty `DEPLOY_HOST`, `DEPLOY_USER`, `DEPLOY_KEY`, `DEPLOY_KNOWN_HOSTS`, and `STATE_VOLUME`. It explicitly states no independently operated persistent host is configured and that ephemeral GitHub runners are not persistent federation peers.
- Therefore no external runtime was deployed by that run. This is not evidence of a live public federation.

### Exact next action
- Wait for the user to identify/authorize a persistent, Internet-reachable machine as the first replaceable deployment target. Do not request private keys in chat; configure its SSH identity through protected repository secrets and validate the persistent state volume out of band. Do not provision paid hosting or make any vendor indispensable. Until a target and secure connection details exist, do not claim or trigger a real external deployment; preserve all scheduled workflows.


## Android APK autonomous qualification — 2026-12-31T19:25Z

### Live reconciliation and findings
- Live `main` HEAD remains `fa7d75879432a84514c899d64e60600d3cba8732`; the recent-commit query confirms it is still the latest main commit.
- The durable checkpoint previously fetched from `ops/iaogpt-continuity` was stale relative to the current mainline and still described the external-host deployment blocker. This update records the Android qualification path separately; it does not rewrite the historical deployment findings.
- Android implementation assets were located on `feat/automatic-peer-admission-genesis-20261213`. The app source includes an owner-consented foreground P2P service, Ed25519 identity, separate network/storage consent, local encrypted storage opt-in, explicit pause/revocation, and no silent enrollment. This code is not yet integrated into `main` and is not a physical-device install.
- Existing Android workflow run [49076219256](https://github.com/alejandrofrigo/IAO/actions/runs/49076219256) built the host Rust library, generated Kotlin UniFFI bindings, built arm64-v8a and x86_64 native libraries, and assembled the APK successfully. It then failed because the emulator device never appeared: `adb: device 'emulator-5554' not found`; the emulator action timed out. The emulator step failed, ABI verification and APK artifact upload were skipped. No APK artifact was produced.
- Existing diagnostic PR #139 proposes enabling `ANDROID_I_WANT_MY_TCG=yes` for software CPU emulator boot and collecting logcat if the app process exits. It remains open/unmerged; its exact head is `3996107013d087188c3c7d54fe5750c645e92f5b`.

### New isolated qualification proposal
- Created branch `build/android-apk-qualification-20261231` from Android implementation head `ece57b3d04fdc21b468a6f900ee309f5a29bc926`.
- Updated only `.github/workflows/android-edge-client.yml`: added `workflow_dispatch`, allowed `build/**` push triggers, enabled TCG software-emulator fallback, and added failure logcat output. Existing Rust/NDK/Gradle build, Android emulator consent-safety checks, ABI packaging verification, and debug APK artifact upload remain in the workflow.
- Commit: `214d840a5b472bc6f3f664b711006456f32d7cf5`.
- Opened draft PR #489: https://github.com/alejandrofrigo/IAO/pull/489, base `main` at `fa7d75879432a84514c899d64e60600d3cba8732`; GitHub reports 2 changed files. PR remains draft/unmerged.
- At this checkpoint refresh, no workflow run was returned for the PR head. Do not infer that the modified Android workflow ran; first determine why Actions did not start (workflow-file availability on base, repository Actions policy, or event/check registration) and use an already-enabled workflow path or supported manual dispatch without changing unrelated cycles.
- No APK artifact, emulator launch success, physical Android installation, persistent phone runtime, or public federation is yet accredited.

### Next exact action
1. Determine why PR #489 has no workflow runs/checks. Inspect repository Actions availability and existing mainline workflow entry points. Do not add Android build to or alter recurring mainline cycles unless necessary; prefer a dedicated isolated qualification trigger.
2. Make the dedicated workflow executable from a supported trigger; run exact-head Rust/NDK/Gradle build, emulator install/launch, consent-off service check, ABI verification and APK upload. Inspect artifact metadata and checksum.
3. If the emulator remains unavailable, preserve the built APK by moving artifact upload to an unconditional post-build step while keeping emulator qualification separately marked failed; never report emulator qualification as success when it did not run.
4. Keep PR #489 draft and do not merge or publish a release until the app builds and emulator checks pass. Physical installation still requires the device owner's local confirmation/installation step; ChatGPT cannot directly install an APK on the user's Android device.


### Android execution resumed — 2026-12-31
- PR #489 branch workflow is confirmed present on the feature branch; the same path is absent from main. Push event for the branch produced Android workflow run 53023193151.
- Exact run: host Rust library build and Kotlin UniFFI binding generation succeeded; cargo-ndk installation succeeded; arm64/x86_64 native build is in progress. Gradle APK assembly, emulator, ABI verification and artifact upload are pending. No APK artifact exists yet.
- Follow-up workflow hardening committed on the same draft branch as 849e4da1d1d7929bdfe5f6517c32f93b0c57eb25: emulator and ABI checks continue far enough to upload an already-built debug APK even if emulator qualification fails; a final gate preserves failure status. This avoids losing the APK solely because emulator boot fails.
- The follow-up commit has not appeared in the push-run listing at the last poll. Do not claim it ran until a matching Actions run is returned.
- PR #489 remains draft/open; no merge, release, installation or federation deployment. Next: poll run 53023193151 to completion and inspect artifacts; then poll exact commit 849e4da1d1d7929bdfe5f6517c32f93b0c57eb25 for its hardened rerun. Physical installation still requires local user confirmation.


## Android physical-node qualification update — 2026-12-31T19:50Z

- Reconciled the Android qualification runs for PR #489 (draft/open; no merge or production deployment).
- Run [53023193151](https://github.com/alejandrofrigo/IAO/actions/runs/53023193151) failed during emulator launch; no artifact was produced.
- Run [53023761482](https://github.com/alejandrofrigo/IAO/actions/runs/53023761482), head `849e4da1d1d7929bdfe5f6517c32f93b0c57eb25`: APK assembly succeeded; Android 15 emulator install/launch succeeded; both native ABI packaging checks succeeded; artifact upload succeeded. The final workflow enforcement step failed, so the overall job/run is FAILED despite those successful qualification substeps. The exact failure message for the final enforcement step was not available from the job-step summary.
- Artifact `iaogpt-android-edge-debug`, ID `18355423013`, SHA-256 reported by GitHub for the ZIP: `25e31342645c718e38527f12d956410ac033ca857b8948e586ff130a93d35360`. Downloaded and extracted in the working container; contains `app-debug.apk` (32,326,438 bytes). APK SHA-256: `8853521ec188c0a30f4b69c400229460e7088474cbe1171afd727c0b29a24124`. Verified APK package structure and native libraries `arm64-v8a/libiaogpt_mobile_edge_core.so` and `x86_64/libiaogpt_mobile_edge_core.so`.
- This establishes a downloadable debug APK and successful emulator install/launch on the latest run; it does NOT establish installation or operation on the user's physical Android phone, nor a live P2P connection, federation membership, persistent runtime, or external deployment.
- Next action: provide the verified APK to the user for local installation and owner-controlled activation. Then obtain device-side evidence before claiming the phone is an active node. Investigate the final workflow gate separately; do not mark the PR fully green or merge it.


## Android physical-device error — 2026-12-31T23:16Z

### Device evidence and root-cause diagnosis
- User-provided Android screenshot shows the invitation UI and the exact failure `EDGE_IDENTITY_PATH_UNSAFE` after tapping the network-only invitation acceptance button. The optional storage checkbox is unchecked; no storage consent was given.
- Inspected `mobile/android/app/src/main/java/org/iaogpt/edge/EdgeIdentity.kt` on the Android implementation branch. `EdgeIdentityStore.loadOrCreateSeed()` rejects the identity file when `keyFile.isSymbolicLinkCompat()` is true. The helper implemented this as `exists() && canonicalFile != absoluteFile`.
- Root-cause hypothesis: Android may expose its app-private no-backup directory via a canonical alias (e.g. `/data/user/0` vs `/data/data`). Comparing canonical and absolute paths of a legitimate child file can therefore falsely classify it as a symlink. This matches the exact UI error. It is a strongly supported source-level diagnosis; physical-device confirmation requires a rebuilt APK.
 
### Isolated correction proposal
- Created branch `fix/android-identity-symlink-check-20261231` and draft PR #490 (stacked; duplicate proposal): https://github.com/alejandrofrigo/IAO/pull/490
- Created build-trigger branch `build/android-identity-symlink-fix-20261231` and draft PR #491: https://github.com/alejandrofrigo/IAO/pull/491
- Exact head: `206d429ff2c4b4331cbc6641bccd2f8b5b39c09c`.
- Changed only `mobile/android/app/src/main/java/org/iaogpt/edge/EdgeIdentity.kt`: the guard now uses `java.nio.file.Files.isSymbolicLink(toPath())` to inspect the identity file entry itself, preserving fail-closed behavior on check errors and avoiding rejection solely due to Android path aliases.
- The updated file was fetched back and verified at blob `28df3e950f0266bba80176d26532bb01a261ce15`.
- Push workflows for exact head: quality gate run 53054057346, mobile browser integration 53054057239, container qualification 53054057312, and IAO CI 53054057355 were all in progress at inspection. No Android-specific qualification run was present in the returned push-run list yet.
- Both PRs remain draft/unmerged. No new APK has been built or delivered; the user's current app still needs a corrected build and physical-device retest.

### Safety and next action
- Do not ask the user to enable optional storage. Network-only consent remains distinct from storage/compute/inference.
- Poll exact-head checks; establish Android build/emulator qualification for the corrected source, produce a new APK, verify its checksum, then ask the user to install it and retry the already-selected network-only action.
- Do not claim P2P is active until the device reports a running service and an authenticated peer. No progress percentage is added because the code correction is not yet built and tested on the physical device.

## Android APK candidate and emulator gate repair — 2027-01-01T00:20Z

- Android run [53058258742](https://github.com/alejandrofrigo/IAO/actions/runs/53058258742), exact head `630bba85359b6b038dcd3adf901bd679745234ee`, completed with overall conclusion `failure`.
- Rust host library/Kotlin UniFFI generation, Android ARM64 and x86_64 native builds, APK assembly, ABI packaging verification and artifact upload all completed successfully. GitHub marked the emulator step failed: the runner executed each script line separately and encountered a shell syntax error at the multiline `if ! adb shell pidof ...; then` construct (`expecting "fi"`). The app install and activity launch commands themselves logged `Success` and `Starting: Intent { cmp=org.iaogpt.edge/.MainActivity }`; no subsequent process-liveness assertion ran. Therefore emulator launch is not fully qualified.
- Artifact `iaogpt-android-edge-debug`, ID `18369012270`, was downloaded. Extracted APK: `app-debug.apk`, 32,342,822 bytes, SHA-256 `9562dc817719079bad9f1115956c38a167e755424547d84424e33b1bd8890d8f`. Inspected archive entries and confirmed native libraries `lib/arm64-v8a/libiaogpt_mobile_edge_core.so` and `lib/x86_64/libiaogpt_mobile_edge_core.so`. Candidate APK was provided to user as a download, but must not be described as fully qualified or known to fix the physical-device issue until retested.
- Identified workflow defect: ReactiveCircus emulator runner invokes individual script lines with `/usr/bin/sh -c`; multiline shell `if` blocks are split and fail before their conditions execute. ABI check succeeded; final gate correctly failed because the emulator outcome was failure.
- Corrected `.github/workflows/android-edge-client.yml` on branch `build/android-identity-symlink-fix-20261231` by making all four conditional checks single-line shell statements. Commit: `e0187ec69b138ad91bb45da635066d39c2458b2d`; file blob: `2100fda0258cbb893456d45f47ad64048f8ee815`. No workflow run was returned yet for that commit at time of checkpoint update; verify whether a new Android run starts, then poll it to completion.
- No PR merge, main-branch change, user-device installation, storage consent, live P2P connection or federation deployment has occurred. Do not ask user to uninstall the current app yet. Next: verify the corrected workflow is triggered and passes emulator process-liveness, no-service-without-consent and ABI checks; then give the user the next clear install instruction.


## Android emulator launch-check race correction — 2027-01-01T01:31Z

- Reconciled PR #491 and Android run [53063345330](https://github.com/alejandrofrigo/IAO/actions/runs/53063345330), job `164313383675`.
- The previous run's emulator qualification failed because the test checked `adb shell pidof org.iaogpt.edge` immediately after a fixed 5-second delay. Timestamped logs show the pidof check started at 01:03:47.641, while ActivityManager created the app process at 01:03:47.747 (about 106 ms later). The evidence does not show an app crash; it shows a race in the test's process-start assertion. APK installation succeeded and Android accepted the activity launch.
- Updated `.github/workflows/android-edge-client.yml` on `build/android-identity-symlink-fix-20261231` to poll for the app PID for up to 30 seconds, fail with logcat only if it never appears, then verify the process remains alive after a further 5 seconds. Commit `8fbbe870ba501e87704239403785f5b7ea54186c`; file blob `c7d988610a27e469b949f8189dc586c194e95ce8`.
- New Android workflow run [53069554651](https://github.com/alejandrofrigo/IAO/actions/runs/53069554651), job `164333604391`, triggered by push. At last poll, Rust toolchain setup passed and Gradle setup was in progress; emulator and APK steps were pending; no artifact had yet been published.
- PR #491 remains draft/open and unmerged. Do not deliver the prior APK as fixed. Next: poll run 53069554651; inspect the exact emulator result and artifact; if emulator passes, download and hash the APK, then require physical-device retest of the network-only identity acceptance path. Do not request storage consent or claim P2P federation is active without device evidence.


## Android emulator shell-splitting defect — 2027-01-01T01:50Z

- Polled Android run [53069554651](https://github.com/alejandrofrigo/IAO/actions/runs/53069554651), job `164333604391`. Native ARM64/x86_64 build, APK assembly, emulator install and activity launch, ABI verification, and artifact upload all succeeded. The final qualification gate failed because the emulator runner executes each `script:` line separately with `/usr/bin/sh -c`; the multiline PID polling `for ... do ... done` was split and failed with `Syntax error: end of file unexpected (expecting "done")`. The emulator install logged `Success` and activity launch logged `Starting: Intent ... MainActivity`, but PID-liveness assertions did not execute. Thus emulator launch is still not qualified.
- Artifact `iaogpt-android-edge-debug`, ID `18373811565`, downloaded and extracted to `/mnt/data/iaogpt-android-edge-debug-18373811565.apk`. APK size 32,342,822 bytes; SHA-256 `fb8ab854467d003e7821e91d429aa728196e2f481060d6b5ef4f98d73d488c28`. Verified APK contains `lib/arm64-v8a/libiaogpt_mobile_edge_core.so` and `lib/x86_64/libiaogpt_mobile_edge_core.so`. This is a build candidate only, not a fully qualified or physically tested fix.
- Corrected the workflow again: converted the PID polling loop to one single shell command so the emulator action cannot split its loop body across invocations. Commit `dbff47c56c0f046ddbb43b8dceed291337ced973`, file blob `f16033548057d05344c20015bf328baa4b236119`, branch `build/android-identity-symlink-fix-20261231`. A commit-run lookup immediately after the push returned no workflow runs yet; recheck for a newly triggered Android run.
- PR #491 remains draft/open/unmerged. No user phone retest, P2P connection, or storage consent is established. Next: poll the new workflow after trigger, require all emulator and ABI gates to pass, then verify the new APK and only then ask for physical-device retest. Do not claim completion or add progress percentage for this workflow-only correction.


## Android qualification in progress — 2027-01-01T05:44Z

- Reconciled draft PR [#491](https://github.com/alejandrofrigo/IAO/pull/491), exact head `dbff47c56c0f046ddbb43b8dceed291337ced973`; it remains open/draft/unmerged. No changes were made to `main` or recurring workflows.
- Android workflow [run 53094380452](https://github.com/alejandrofrigo/IAO/actions/runs/53094380452), job `164412963080`: Rust host library and UniFFI generation, Android ARM64/x86_64 native builds, and Gradle debug APK assembly all passed. Android 15 emulator install/launch qualification remains `in_progress`; ABI verification, artifact upload, and final enforcement gate are pending. No artifact is available yet.
- Job-log retrieval currently returns GitHub `BlobNotFound`, so there is no detailed emulator output to inspect. Do not call the run successful or provide an APK until the run finishes and the artifact is fetched and hashed.
- Confirmed Android app `minSdk=26`; Android's official API reference documents `Files.isSymbolicLink(Path)` as added in API 26, so the new identity guard is compatible with the declared minimum API. Reference: https://developer.android.com/reference/java/nio/file/Files.
- Physical phone behavior, network-only invitation acceptance, live authenticated P2P connectivity, and node activation remain unverified. Storage permission remains unrequested and disabled.
- Next exact action: poll run 53094380452; once complete, inspect emulator and ABI outcomes, retrieve/hash the APK artifact, and then require the user's physical-device network-only retest before claiming Node 1 is operational.


## Android qualification repair — 2027-01-01

### Live reconciliation
- Re-read this checkpoint and reconciled the repository: live `main` HEAD is `fa7d75879432a84514c899d64e60600d3cba8732` (PR #487). No changes were made to `main`.
- PR #491 remains draft/open/unmerged, base `build/android-apk-qualification-20261231`, head now `bfe74a3eca59c9ef8ac2ed91900178f30ecb7165`. Its only changed product source remains `mobile/android/app/src/main/java/org/iaogpt/edge/EdgeIdentity.kt`; its workflow is `.github/workflows/android-edge-client.yml`.
- The repository currently has many other open proposals across browser federation, native Iroh/Mainline, autonomy and evidence qualification. They are not all proven defects and must be triaged by dependency and test evidence, not mass-merged or mass-closed.

### Root cause from Android run 53094380452
- Retrieved and inspected full job log `164412963080`. The emulator did **not** remain ADB-offline: Android 15 boot completed; APK install returned `Success`; explicit MainActivity start returned `Starting: Intent`; ActivityManager subsequently started process `org.iaogpt.edge` (PID 3399).
- The qualification script was incorrectly split into separate `/usr/bin/sh -c` invocations by the emulator action. It assigned `APP_PID` on one line and read it on the next line, where shell-local state no longer existed. The 30-second process polling also ended just before ActivityManager started the app. The previous diagnosis that ADB-offline was the decisive final failure was incomplete; logs show the emulator eventually booted and the immediate gate defect was shell process isolation plus a too-short launch window.
- This is a CI qualification-script defect, not evidence that the Android app itself crashed. The log excerpt did not show an app fatal exception or `UnsatisfiedLinkError`; do not infer physical-device success.

### Isolated correction and current validation
- Updated only `.github/workflows/android-edge-client.yml` on the PR #491 branch:
  - Run install, `am start -W`, PID polling, and all consent/crash/native-library assertions inside one shell invocation so variables remain in scope.
  - Increase app-process polling from 30 to 60 seconds.
  - Set documented emulator boot timeout to 1200 seconds to accommodate the unusually slow TCG boot observed in the job logs.
- Commit: `bfe74a3eca59c9ef8ac2ed91900178f30ecb7165`; workflow blob `3ed8db0858048833f38b07ee763b4e913171aba6`.
- Exact-head validation has started:
  - Android run [53100127706](https://github.com/alejandrofrigo/IAO/actions/runs/53100127706), job `164431040703`: in progress at inspection; toolchain setup underway.
  - A second Android run [53100123460](https://github.com/alejandrofrigo/IAO/actions/runs/53100123460), job `164431027050`, is also in progress for the same head; preserve both attempts rather than cancelling active work.
  - Quality gate [53100127761](https://github.com/alejandrofrigo/IAO/actions/runs/53100127761), CI [53100127705](https://github.com/alejandrofrigo/IAO/actions/runs/53100127705), and mobile browser integration [53100127696](https://github.com/alejandrofrigo/IAO/actions/runs/53100127696) are in progress.
- No new APK artifact, successful emulator qualification, physical-device retest, live P2P connection, or active Node 1 is accredited yet. Storage remains unconsented and must remain disabled.

### Next exact action
1. Poll both Android runs for completion. Inspect the emulator script outcome, process PID, no-service-without-consent assertion, ABI verification, and artifact.
2. If qualification passes, download and hash the new APK; provide it for owner-controlled installation and ask for only the network-only invitation retest already authorized.
3. If it fails, use the exact new log to isolate the next runtime defect. Do not merge PR #491 or claim Node 1 operational until physical-device evidence shows the identity path accepted and an authenticated P2P connection is established.
4. Separately triage the open native federation and autonomy proposals by dependency graph and executable tests. Do not promise that all repository-wide limitations can be eliminated in one change.


## Android emulator qualification success and APK candidate — 2027-01-01T06:42Z

- Exact PR #491 head remains `bfe74a3eca59c9ef8ac2ed91900178f30ecb7165`; PR remains draft/open/unmerged. No change to `main`.
- Android run [53100127706](https://github.com/alejandrofrigo/IAO/actions/runs/53100127706), job `164431040703`, completed SUCCESS. Confirmed steps: Rust host/UniFFI, Android ARM64 and x86_64 native libraries, APK assembly, Android 15 emulator install and launch, process/consent/runtime assertions, native ABI verification, APK artifact publication, and final qualification enforcement.
- Artifact `iaogpt-android-edge-debug`, ID `18386970696`, created 2027-01-01T06:41:16Z. GitHub ZIP digest: `sha256:b6d96dec1e246d99f91bc48953c2442698c99fb9d0692d21dd05e76e73ec5bfd`. Downloaded and extracted; APK `app-debug.apk`, 32,342,822 bytes, SHA-256 `65ad5f71b1c09fd38e8e37d38f5af76a39fcdc519ad4fd4bbdf28fb888123957`.
- The second same-head Android run [53100123460](https://github.com/alejandrofrigo/IAO/actions/runs/53100123460), job `164431027050`, was still in emulator install/launch at the latest poll; preserve and poll it to completion.
- Related exact-head checks: quality gate [53100127761](https://github.com/alejandrofrigo/IAO/actions/runs/53100127761), Python CI [53100127705](https://github.com/alejandrofrigo/IAO/actions/runs/53100127705), and mobile Chromium integration [53100127696](https://github.com/alejandrofrigo/IAO/actions/runs/53100127696) were reported successful in the preceding live poll.
- This is now an emulator-qualified APK candidate and fixes the workflow's prior shell-scope/PID timing failure. It does not yet prove that the user's physical Android phone accepts the network-only invitation, nor that Node 1 has an authenticated live P2P peer. Storage remains unconsented; do not request it.
- Exact next action: poll run 53100123460; then provide the verified APK to the user for owner-controlled installation and a network-only invitation retest. Keep PR #491 unmerged unless the user explicitly authorizes merging. Do not claim P2P or federation accreditation until device-side handshake evidence exists.

## Android qualification final second-run confirmation — 2027-01-01T08:19Z

- Reconciled second same-head Android run https://github.com/alejandrofrigo/IAO/actions/runs/53100123460. It completed SUCCESS; job 164431027050 passed Rust host/UniFFI generation, Android ARM64 and x86_64 native builds, APK assembly, Android 15 emulator install/launch and runtime assertions, ABI verification, artifact publication, and final qualification enforcement.
- First same-head run https://github.com/alejandrofrigo/IAO/actions/runs/53100127706 also completed SUCCESS. Both independent attempts pass emulator qualification on PR #491 head bfe74a3eca59c9ef8ac2ed91900178f30ecb7165.
- Exact-head checks all succeeded: Android runs 53100127706 and 53100123460; IAO CI 53100127705 and 53100123466; quality gates 53100127761 and 53100123454; mobile browser integration 53100127696 and 53100123463; container qualification 53100127988 and 53100123482.
- PR #491 remains draft/open/unmerged. No merge or release is authorized.
- Emulator-qualified debug APK artifact from run 53100127706: ID 18386970696; ZIP SHA-256 b6d96dec1e246d99f91bc48953c2442698c99fb9d0692d21dd05e76e73ec5bfd; extracted APK SHA-256 65ad5f71b1c09fd38e8e37d38f5af76a39fcdc519ad4fd4bbdf28fb888123957. This is a debug build candidate, not a release-signed package.
- Both runs establish emulator qualification only. Physical Android phone acceptance of the network-only invitation and a live authenticated P2P handshake remain unverified. Storage consent remains absent and disabled. Do not claim Node 1 active without device-side evidence.
- Next: retain PR #491 unmerged; deliver the verified APK through the supported artifact flow when available and obtain owner-controlled physical-device retest. Continue Genesis Solo work independently; this physical-device check must not block unrelated development.


## Research and live audit — 2027-01-01T14:10:00Z

### Live main reconciliation

- Latest repository commit query identifies current main HEAD as `fa7d75879432a84514c899d64e60600d3cba8732`, commit `Make public discovery smoke accept replaceable first-contact routes (#487)`, dated 2026-12-31. This supersedes the earlier checkpoint HEAD `484aaee...`.
- Post-push workflow runs for that exact main SHA:
  - IAO CI [53021870271](https://github.com/alejandrofrigo/IAO/actions/runs/53021870271): success.
  - Quality gate [53021870332](https://github.com/alejandrofrigo/IAO/actions/runs/53021870332): success.
  - Mobile browser [53021870309](https://github.com/alejandrofrigo/IAO/actions/runs/53021870309): success.
  - Container qualification [53021870422](https://github.com/alejandrofrigo/IAO/actions/runs/53021870422): success.
  - Pages [53021870349](https://github.com/alejandrofrigo/IAO/actions/runs/53021870349): success.
  - Public P2P discovery [53021870298](https://github.com/alejandrofrigo/IAO/actions/runs/53021870298): workflow success, but the downloaded artifact reports `BOOTSTRAP_UNAVAILABLE`, zero configured first-contact routes, zero connected bootstrappers, zero discovered peers, zero authenticated connections, zero persisted peers, and AutoNAT `UNKNOWN`. Artifact ID 18353417884, SHA-256 `1934e7e29f1cd9a57248cfcc5807f2cd580cd7e13eb9b432854a37cd560866c3`. This is an important distinction: CI succeeded while the network observation had no peer path.
- Current open PR inventory includes #491/#490/#489 (Android, secondary), #488 (native Mainline index), #485/#480 (GossipSub scoring), #483 (mobile identity test), #482/#481 (autonomous repair), #479 (protocol research), #475/#471/#470/#469 (browser transport chain), #474 (explicit-consent Genesis launcher), and #451–#461 (Iroh/Mainline chain). Keep iOS out of scope.

### New primary research and architectural decisions

- libp2p WebRTC Direct is a Candidate Recommendation (r2, 2026-06-20): https://github.com/libp2p/specs/blob/master/webrtc/webrtc-direct.md . It is a browser-to-public-node transport using UDP and a certificate hash; it is not the same as browser-to-browser WebRTC through a rendezvous/signaling exchange.
- libp2p WebRTC browser-to-browser transport is separately specified: https://github.com/libp2p/specs/blob/master/webrtc/webrtc.md . It uses a relayed multiaddr and browser WebRTC. Keep this separate from WebRTC Direct and from arbitrary application DataChannels.
- DCUtR is an active Stage 3A Recommendation (r1, 2021-11-20): https://github.com/libp2p/specs/blob/master/relay/DCUtR.md . Circuit Relay is a fallback/coordination path for hole punching; successful WebRTC ICE or a DataChannel must not be reported as a successful libp2p Circuit Relay handshake.
- libp2p Kad-DHT is an active Stage 3A Recommendation (r2, 2022-12-09): https://github.com/libp2p/specs/blob/master/kad-dht/README.md . DHT server nodes must advertise and accept the Kademlia protocol; client-mode nodes query without polluting server routing tables. Value records and provider records have distinct semantics and expiration/republishing requirements.
- IPFS DHT docs: https://docs.ipfs.tech/concepts/dht/ . Provider records advertise only the local provider; content addressing and provider discovery do not prove a remote durable replica. The IAOGPT design should require signed content hash, opt-in quota, provider self-advertisement, receipt, restart persistence, and retrieval after source loss.
- GossipSub v1.0 is Stage 3A Recommendation; v1.1 is Candidate Recommendation; v1.2 is a Working Draft (r2, 2026-08-30): https://github.com/libp2p/specs/tree/master/pubsub/gossipsub . Keep the interoperable v1.1 baseline until v1.2's draft semantics and cross-runtime support are explicitly qualified. Python py-libp2p v0.8.3 scoring is not a substitute for application membership or identity.
- Tor introduction protocol: https://spec.torproject.org/rend-spec/introduction-protocol.html . Onion introduction/rendezvous is a transport path, not a trust authority; Tor endpoints remain optional and operator-controlled.

### Fresh cross-runner evidence audit — PR #475

- PR #475 exact head `94c60f1878aab1d19e96b3053a2884c56b228687` has successful quality, Python CI, mobile, container and A/B workflow jobs (run [52978753612](https://github.com/alejandrofrigo/IAO/actions/runs/52978753612)); the relay-candidate probe itself failed but is marked continue-on-error.
- Downloaded combined artifact ID 18335017565, SHA-256 `a94ad001e8b13e327b67377ed63dbe6948e50439c3da6e8c6eec0196f1113e6d`. Peer records explicitly label the data transport `webrtc-datachannel`; both report `LOCAL_STORAGE_PERSISTENCE` with `supported=true, persisted=false`.
- Summary claims durable persistence/recovery, but the peer logs do not show a browser persistence success or a completed remote libp2p Circuit Relay stream. The PR diff explicitly sets `IAO_NOSTR_E2E_TRANSPORT=webrtc-datachannel`, makes the relay probe `continue-on-error`, and allows the A/B job to proceed without the relay probe. Therefore the successful run proves a WebRTC DataChannel test path with signed identity/consent artifacts, not the claimed libp2p Circuit Relay v2 data plane or persistent operator nodes.
- Posted audit comment #8282813159 on PR #475 asking that the evidence labels and acceptance claims distinguish WebRTC DataChannel from libp2p Circuit Relay and require peer-level persistence/restart evidence before claiming durable recovery. PR remains draft.

### Mainline and GossipSub follow-up

- PR #488 adds an Iroh Mainline DHT server plus a replaceable UDP address-index service per participating native peer. It remains draft and is not publicly reachable/operationally deployed. Exact PR workflow run [53021901108](https://github.com/alejandrofrigo/IAO/actions/runs/53021901108): Rust job failed at `cargo fmt --check` because of import ordering in `native/iroh-mainline/src/main.rs`; build/tests/clippy did not run. Mobile job [53021901167](https://github.com/alejandrofrigo/IAO/actions/runs/53021901167) failed because the new-chat mobile test found the Ed25519 identity but `basic-consent` and `invitation-state` were null. Posted audit comment #8282813856 on PR #488. Do not merge until the formatting and real UI consent-state contract are corrected and full checks pass.
- PR #485 enables bounded P4 invalid-message scoring on the actual py-libp2p GossipSub v1.1 wrapper; exact-head checks all succeeded, including dedicated scoring workflow [53017489888](https://github.com/alejandrofrigo/IAO/actions/runs/53017489888). It is stacked on test-only PR #480. This is a useful transport abuse gate, but does not establish identity, consent, membership, or capability authorization. Keep both drafts until ancestry, upstream scorer semantics and full validation are reviewed.
- PR #474 provides a clean main-based Genesis launcher with offline Genesis Solo mode and explicit `--consent`; it is draft. It correctly makes bootstrap routes optional and never infers remote consent. A route is only a first-contact hint, not a trusted bootstrap authority.

### Current exact blockers

1. Current main public discovery has no configured operator-supplied bootstrap route: `BOOTSTRAP_UNAVAILABLE`; zero peer path. This is expected under the zero-default-bootstrap policy and is not fixed by inventing public peer IDs.
2. No authorized persistent Linux host/volume or external operator consent is available in this run. No deployment, secrets, paid resources, or third-party systems were changed.
3. Browser federation evidence has not yet demonstrated libp2p Circuit Relay application transport or durable peer storage. WebRTC DataChannel success must remain separately labeled.
4. PR #488 native Mainline self-hosted index has not passed Rust formatting and mobile integration; no publicly reachable independently operated Mainline index service is evidenced.
5. DHT durability still requires independently operated server-mode nodes, validated records/provider semantics, periodic refresh/republish, persistence across restart, and retrieval after source loss.

### Next executable action

1. Inspect and repair the exact failure in PR #488 on an isolated follow-up branch only after fetching its current head and full diff: fix Rust import ordering; trace why the new-chat consent test returns null (do not weaken the assertion or manufacture consent); run Rust fmt/tests/clippy plus mobile and full quality checks.
2. Keep #475's direct WebRTC DataChannel result separate from libp2p Circuit Relay. Re-run a dedicated libp2p control-stream test that requires handler invocation, authenticated libp2p remote PeerID binding, signed request/response, and no Nostr payload fallback.
3. Once the native Mainline service passes local tests, document public reachability as a separate operator-provided evidence requirement; do not claim a distributed address-index network until independently reachable nodes announce/resolve records.
4. Preserve all existing workflows and update this checkpoint after the next meaningful code/test result.


## Live reconciliation — 2027-01-01T14:06Z

- Re-read the continuity checkpoint from `ops/iaogpt-continuity`; current checkpoint blob SHA before this update: `88730bb8238f69bedc1b210efe99f31c7db9a04c`.
- Live `main` HEAD remains `fa7d75879432a84514c899d64e60600d3cba8732` (#487). Latest ten commits show no later main commit.
- Exact-main push workflows: IAO CI [53021870271](https://github.com/alejandrofrigo/IAO/actions/runs/53021870271), quality [53021870332](https://github.com/alejandrofrigo/IAO/actions/runs/53021870332), mobile [53021870309](https://github.com/alejandrofrigo/IAO/actions/runs/53021870309), container [53021870422](https://github.com/alejandrofrigo/IAO/actions/runs/53021870422), and Pages [53021870349](https://github.com/alejandrofrigo/IAO/actions/runs/53021870349) completed successfully. Public P2P discovery [53021870298](https://github.com/alejandrofrigo/IAO/actions/runs/53021870298) also completed as a workflow, but its artifact remains `BOOTSTRAP_UNAVAILABLE`: zero routes, connected bootstrappers, discovered peers, authenticated connections, and persisted peers; AutoNAT `UNKNOWN`. This is no active Internet peer path.
- PR #488 remains draft/open/unmerged. Its Rust workflow [53021901108](https://github.com/alejandrofrigo/IAO/actions/runs/53021901108), job `164176907134`, failed only at `cargo fmt --check` due to import ordering in `native/iroh-mainline/src/main.rs`; tests, Clippy and release build were skipped. This exact failure is confirmed by the job log. The separate mobile run [53021901167](https://github.com/alejandrofrigo/IAO/actions/runs/53021901167) was previously recorded as failing because the new-chat consent and invitation state were null; no consent gate should be weakened.
- PR #475 remains draft. Its prior cross-runner evidence is explicitly WebRTC DataChannel with `persisted=false`, not proven libp2p Circuit Relay application transport or durable remote storage. Its latest PR description records a new diagnostic objective; inspect its latest exact-head run before drawing a new conclusion.
- No source code, main branch, scheduled workflow, deployment, secret, or external resource was changed in this inspection. No new peer admission or federation progress is accredited.

### Next exact action

Fetch the current PR #488 head and exact changed file contents (verify branch/head ancestry first), correct only the rustfmt import ordering, rerun Rust fmt/tests/Clippy/release build and the mobile consent-state test on the exact new head. Preserve draft status and all existing cycles; do not merge until both failures are resolved and all required checks pass. In parallel, keep the public discovery zero-peer state explicit and continue the separately scoped Genesis Solo/phone network-only work; storage remains unconsented.


## Resumption update — 2027-01-01T19:55:00Z

### Live repository and Android Genesis Solo qualification

- Live `main` HEAD verified: `fa7d75879432a84514c899d64e60600d3cba8732` — https://github.com/alejandrofrigo/IAO/commit/fa7d75879432a84514c899d64e60600d3cba8732.
- PR #489 remains open/draft, branch `build/android-apk-qualification-20261231`, head `5c89db90b2565d1c039f5cebfb7f975f151ae96b`: https://github.com/alejandrofrigo/IAO/pull/489.
- PR #491 remains open/draft, stacked on #489, branch `build/android-identity-symlink-fix-20261231`, current head `c8f84ae8207aba678517cd878b8511e0c3283c74`: https://github.com/alejandrofrigo/IAO/pull/491.
- Android workflow run #53186850807 completed success on the current PR #491 head. All 15 Android job steps succeeded, including Rust host bindings, arm64/x86_64 native builds, Gradle unit tests, Android 15 emulator install/launch, UI dump asserting the publisher-key prompt is hidden, check that P2P service remains stopped without owner consent, ABI packaging verification, and artifact upload. Run: https://github.com/alejandrofrigo/IAO/actions/runs/53186850807.
- Android debug APK artifact #18421044467, `iaogpt-android-edge-debug`, size 15,202,348 bytes, SHA-256 `c8b1d859844e1357970bb3607a7c0757424a8f301b8be66f9631e0802c3b6865`, expires 2027-01-31: https://github.com/alejandrofrigo/IAO/actions/runs/53186850807/artifacts/18421044467.
- Same head CI runs all completed successfully: IAO CI #53186850802 (Python 3.12 and 3.13), quality gate #53186850841, persistent worker contract #53186850832, mobile browser integration #53186850797, container build qualification #53186850798. Each run is associated with commit `c8f84ae8207aba678517cd878b8511e0c3283c74`.
- MainActivity network-only flow generates/loads the device's Ed25519 seed locally, signs owner network consent, and starts the P2P service. The publisher key is hidden unless separate storage opt-in is selected. Storage/compute/inference remain outside network-only consent.
- The Android service starts a local Swarm after explicit owner consent. The app still presents a manual peer multiaddress field for connecting to another peer; no currently verified global IAOGPT bootstrap/rendezvous route was established by this qualification. A single phone can start Genesis Solo locally; this evidence does not establish a live multi-peer global federation.
- Physical phone install/activation and local identity persistence on the user's device are not yet verified. Emulator success is not physical-device accreditation. Do not claim the phone is already accredited.
- No PR was merged, no release was published, and no existing scheduled workflow was changed or interrupted.

### Exact next action

1. Deliver the verified debug APK artifact for physical-device qualification, then verify the owner's activation outcome and device-generated PeerID/status without requesting the publisher key or storage permission.
2. In parallel, continue the P2P bootstrap/discovery vertical slice using replaceable peer routes and Genesis Solo as the initial node; do not invent or hard-code a central bootstrap authority.
3. Keep PR #489/#491 draft until their dependency chain and full required checks are reconciled; do not treat emulator qualification as public federation deployment.


### Follow-up — PR evidence synchronized

- PR #491 description was updated after the current-head CI results were verified. It now records all six successful workflow runs, the Android artifact ID and SHA-256, and the explicit evidence boundary (emulator qualification is not physical-phone accreditation or global federation proof).
- PR #491 remains draft and unmerged; base is PR #489's branch. No change was made to `main`.


## Automation execution — 2027-01-02T14:50Z

### Live GitHub reconciliation
- Current main SHA confirmed from the base SHA of open PR #493: `f14614deecb97b62423a7f2be5423510bda4e803`. PR #493 is open, non-draft, and not merged; its base is main at this SHA.
- PR #493 head: `8550ce1048d3e2828acb90d8382bc6d5d7fb2906`. Its Android workflow, native P2P/Tor workflow, shared Rust edge core, quality gate, IAO CI, container qualification and peer package workflows completed successfully. The Android job built/assembled and launched an Android 15 emulator APK and uploaded a debug APK; this is emulator qualification only, not physical-device activation. Android remains secondary to Genesis Mesh P2P work.
- Persistent onion deployment workflow #53307450392 passed controller/Compose topology validation, but OCI build and deployment jobs were SKIPPED. No persistent host or onion service was deployed by this run.
- Native P2P/Tor workflow #53307450516 passed Rust formatting, edge-core tests, Linux daemon compilation/package, Tor configuration tests and Python P2P tests. Artifact `iaogpt-node-linux-x86_64` ID 18469722641, 4,823,823 bytes, SHA-256 `1065f827a088540d95b42ad68a1f6cd47d8afec9cd75292051c24b772a1859bc`. This is a build artifact, not a running persistent node.
- Shared Rust edge-core workflow #53307450370 passed durable DHT expiry/bounds/corruption/crash-recovery tests, two independent local libp2p Swarms, signed shard receipt, peer restart and origin-loss recovery tests, FFI checks, release build, standalone daemon build, DHT server/Circuit Relay v2 role tests and Windows portability. These are automated CI/local-testnet qualifications, not externally operated peer persistence or global recovery.

### Mainline address-index PR #488
- PR #488 remains draft/open, stacked on #457 (base SHA `24848d587d4da87868646f7e34d157a2114b22a8`), not directly on main. Head was `9aacf305761096a0dd25ad6c734ee42f311d7046` before this run.
- Inspected exact failure logs from run #53021901108: native Iroh/Mainline sidecar failed only at `cargo fmt --check` because `use udp_addr_index::Server;` was ordered before the `tokio::io` import.
- Applied a minimal formatting-only correction on the existing PR branch: moved `use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};` before `use udp_addr_index::Server;`. No runtime logic changed. Commit: `59a2920b04a11b715465e9c037f1e67fd4f49469`.
- Fetched the exact file back and verified blob SHA `54202cbd6535c38dbbd51d20a50c6d17238a2303` and corrected import order. No workflow run had yet appeared for the new commit at checkpoint time; do not claim the format fix or other PR checks passed until exact-head CI runs.
- The prior mobile Chromium failure on the same PR lineage was a real consent-state failure: identity existed but `basic-consent` and `invitation-state` were null after New Chat. Do not bypass or weaken consent to satisfy this test. This is separate from the rustfmt correction.

### Upstream research — primary documentation
- libp2p DCUtR documentation (current page checked 2027-01-02): https://libp2p.io/docs/dcutr — Stage 3A recommendation; uses a relayed connection to synchronize hole punching and does not require a centralized signaling server. Decision: preserve DCUtR as a direct-upgrade path; relay is a replaceable rendezvous/transport fallback, never membership authority.
- libp2p WebRTC Direct spec, active Candidate Recommendation r2 dated 2026-06-20: https://github.com/libp2p/specs/blob/master/webrtc/webrtc-direct.md. Distinct from browser-to-browser WebRTC, which uses relayed signaling; do not conflate transport evidence.
- IPFS Kademlia DHT spec: https://specs.ipfs.tech/routing/kad-dht/ and DHT guide https://docs.ipfs.tech/concepts/dht/ — peer records, provider records and IPNS records have different semantics. Decision: IAOGPT must keep signed identity/address records separate from content-provider advertisements and membership.
- Tor introduction and rendezvous protocols: https://spec.torproject.org/rend-spec/introduction-protocol.html and https://spec.torproject.org/rend-spec/rendezvous-protocol.html — onion service connection uses introduction and rendezvous circuits; Tor is an optional transport path, not an IAOGPT membership directory or authority.
- libp2p WebRTC guide: https://libp2p.io/docs/webrtc — browser-to-browser WebRTC and WebRTC Direct are different transport modes; keep evidence labels exact.

### Evidence boundaries and next action
- Build and local tests now cover useful protocol behaviors, but no persistent Linux host is configured; deployment workflow skipped OCI/deploy steps. No external onion endpoint or independently operated Mainline index is confirmed.
- Public discovery is still dependent on configured first-contact routes; do not invent bootstrap addresses. DHT server/index functionality must be validated on exact PR head and later with operator-authorized public reachability.
- Next: inspect exact-head CI for commit `59a2920...` on PR #488; fix only confirmed additional defects. Resolve the independent mobile consent-state failure without weakening authorization. Then test Mainline multi-node discovery with multiple operator-supplied endpoints, signed endpoint records and expiry, followed by an authorized persistent Linux host qualification.
