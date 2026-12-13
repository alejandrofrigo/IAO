# IAO persistent build supervisor — operations contract

Status: `IMPLEMENTED_FOR_REVIEW`
Production runtime status: `BLOCKED_HOST_REQUIRED`

This contract separates repository validation from persistent execution. GitHub Actions may lint, test, build, and publish evidence, but hosted runners are ephemeral and are not the 24/7 daemon.

## Required runtime properties

The authorized dedicated host must run the reproducible worker container with:

- durable queue state on a host-mounted volume;
- lease ownership with expiry and heartbeat renewal;
- crash/restart recovery that requeues expired work;
- checkpoint persistence before and after every handler step;
- bounded concurrency (default 1, configurable only within an allowlisted range);
- idempotency keys and duplicate suppression;
- sanitized structured logs with secret redaction;
- health, readiness, liveness, and metrics endpoints;
- SIGTERM/SIGINT graceful shutdown with a bounded drain period;
- operator approval for privileged actions;
- primary-device signature verification before task admission;
- task allowlist; no arbitrary shell or untrusted code execution.

## Deployment contract

No deployment is considered active until all of the following are true on the same authorized host:

1. The image is built from a pinned repository commit and its digest is recorded.
2. The state volume is writable by the non-root worker user.
3. The worker starts with an explicit persistent state path.
4. A restart test proves that an in-flight leased task is recovered exactly once.
5. A readiness probe is green only after queue, audit, and authority checks pass.
6. A signed evidence bundle records image digest, commit, test results, restart result, and host identity.
7. No secret is present in Git, image layers, or logs.

## Acceptance evidence

Required evidence is reproducible and must be attached to the pull request or release:

- unit/integration test result for durable queue, leases, heartbeat, checkpoints, dedupe, shutdown, and audit redaction;
- container build result;
- healthcheck result;
- restart/recovery result on a persistent host;
- explicit result for the LLM adapter probe;
- explicit result for primary-device signature verification;
- explicit result for independent peer/Tor/libp2p connectivity.

Until the persistent-host and external-connectivity items are proven, the correct status is `BLOCKED_HOST_REQUIRED` and not “production complete”.

## Safety boundary

The worker may execute only signed, authorized, allowlisted tasks. Peer discovery or identity authentication does not grant task execution, storage, administrative, or deployment privileges. No code is executed on third-party machines without explicit consent and an operator-approved enrollment.
