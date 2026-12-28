# IAOGPT public chat availability evidence

## Purpose

This monitor measures the public, new IAOGPT chat at:

- https://alejandrofrigo.github.io/IAO/iaogpt-gpt.html

It is intentionally independent of the federation bootstrap. A zero-peer federation does not mean the web chat is down, and a successful page response does not prove federation admission.

## What each run checks

1. The public chat URL returns a successful HTTP response.
2. Required chat controls and the expected page markers are present.
3. Every same-origin script and web manifest referenced by the page can be fetched.
4. At least one Transformers.js CDN is reachable.
5. The Qwen model configuration metadata is reachable from Hugging Face.
6. Each runner writes a timestamped JSON evidence artifact and a readable Actions summary.

The workflow is configured for a quarter-hour schedule and for relevant source changes. GitHub only activates scheduled workflows from the repository's default branch; while this PR is open, its pull-request trigger is the validation path. The recurring schedule becomes active only after the workflow is merged into the default branch. It uses two GitHub-hosted runner operating systems (Ubuntu and Windows) to reduce dependence on a single runner environment. This is runner diversity, **not a guarantee of distinct geographic regions or independent providers**.

## Public evidence

Open the GitHub Actions workflow named **IAOGPT public chat availability** and inspect each run. Download the per-run JSON artifacts to inspect exact timestamps, HTTP statuses, response times, and failures. Artifacts are retained for 90 days.

A missing or stale report is not a green status. Scheduled GitHub Actions can be delayed or skipped, so the last successful result must always be read together with its timestamp.

## What this does not prove

- It does not promise or certify 100% future uptime.
- It does not yet execute a full model inference on a real visitor device.
- It does not provide continuous probes from independent global regions.
- It does not make GitHub Pages, GitHub Actions, a CDN, or Hugging Face highly available.
- It does not prove federation membership, external peers, durable replication, or recovery.

## Open path toward stronger availability

To make stronger claims, IAOGPT still needs independently operated volunteer probes in multiple networks and regions, each publishing signed probe receipts; a browser E2E that loads the real model and obtains a response; and a resilient hosting/model distribution arrangement with independently controlled origins. These additions must be opt-in, open, auditable, and must not silently use third-party infrastructure or incur costs.

The correct public claim is the measured availability over a named observation window, with probe coverage, sample count, latency percentiles, and incident history—not an unqualified "100% active".
