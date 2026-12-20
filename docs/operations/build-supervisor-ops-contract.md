# IAO persistent worker — operational contract

Status: `IMPLEMENTED_FOR_REVIEW`
Production runtime status: `BLOCKED_HOST_REQUIRED`

This document distinguishes code that exists from host-level behavior that has not yet been proven. GitHub Actions runners are finite CI jobs, not a persistent supervisor or a 24/7 worker host.

## Scope reduction decision

Android is not a Phase 1 production dependency. Its emulator qualification workflow is now manual-only and cannot block the core backend/worker CI path. The Android source and Rust edge-core are retained, not deleted: the available evidence does not prove that the shared Rust transport is unusable, and deleting it would risk removing useful P2P functionality. Android returns to the release path only after its manual workflow passes and an owner-consented device test demonstrates the required authority/consent behavior.

No feature is considered production merely because its source compiles. Unverified adapters, transports, and engines must remain disabled or explicitly unavailable; they must not be represented as active capacity.

## What the repository currently implements

The worker entry point is `python -m omega.task_worker` (also the command in `Dockerfile.worker`). It is a separate process; starting the HTTP API does not start it.

Implemented in the current repository:

- durable task, lease, idempotency, plan, and audit records in the configured `Store` database;
- lease renewal while a task is executing, with stale-lease completion rejected;
- operator-session and primary-device authority revalidation before task execution;
- allowlisted, read-only tool execution; chat generation is separately authorized and does not grant tool authority;
- startup recovery of expired `RUNNING`/`VERIFYING` tasks;
- periodic worker heartbeat written to the state directory and consumed by `omega.worker_health`;
- startup plan reconciliation and bounded polling;
- SIGTERM/SIGINT stop handling and a bounded heartbeat-thread join;
- a non-root worker image with a Docker healthcheck and `/var/lib/iao` volume declaration.

### Recovery semantics — important

The current implementation is deliberately fail-closed, not automatic replay:

- tasks whose lease expired while in `RUNNING` or `VERIFYING` are marked `FAILED` with `PROCESS_INTERRUPTED`;
- interrupted tasks are **not** automatically re-enqueued or replayed;
- dependent plan steps are reconciled and blocked after an interrupted child;
- the durable task/plan records remain available for audit and operator-directed resubmission.

Do not describe this as “exactly-once task recovery” or “automatic retry”. A future retry design must add an explicit idempotent recovery policy and tests before changing this behavior.

## Not implemented or not yet externally qualified

- No separate application-level build-supervisor daemon is present in this PR. Process supervision must be provided by the authorized host's container runtime (for example, a restart policy) or a reviewed host service manager.
- Generic per-handler checkpoint/restore is not implemented. Durable task and plan state is not equivalent to resumable checkpoints inside an arbitrary handler.
- No persistent host has started this image in the user's infrastructure.
- No production heartbeat, host restart recovery, signed host evidence bundle, external LLM call, or independent peer connectivity has been verified on that host.
- The CI container build and healthcheck definition do not prove that the container is running.

## Runtime configuration

The worker and API must use the same authorized persistent state volume and compatible production identity/audit configuration. Do not start a second isolated state database and then claim it is processing the API's queue.

Required production settings:

- `APP_ENV=production`;
- `OMEGA_TOKEN_KEY` with at least 32 characters;
- `AUDIT_HMAC_KEY` with at least 32 characters;
- `IAO_STATE_DIR` (preferred) or `OMEGA_STATE_DIR`, pointing to the mounted persistent state directory; the image default is `/var/lib/iao`;
- a production-ready operator identity authority in that same state directory.

Model configuration is selected through `MODEL_ADAPTER` (or the legacy `MODEL_PROVIDER`) and the corresponding provider credential must be injected through the authorized secret mechanism. The adapter may be disabled; in that case chat tasks fail with `MODEL_ADAPTER_NOT_CONFIGURED` or provider-unavailable errors. Never put provider credentials in Git, image layers, command-line arguments, or logs.

Optional worker tuning:

- `IAO_WORKER_ID`;
- `IAO_WORKER_LEASE_SECONDS` (default 60);
- `IAO_WORKER_POLL_SECONDS` (default 1).

The image sets `OMEGA_STATE_DIR=/var/lib/iao` and runs as non-root user `iao`. The mounted directory must be writable by that user. The worker healthcheck reads the heartbeat from the same state directory.

## Host deployment prerequisites

The deployment workflow requires these protected values, configured only in the authorized GitHub environment or deployment secret store:

- `DEPLOY_HOST`: DNS name or IP of the authorized Linux host;
- `DEPLOY_USER`: dedicated SSH deployment account;
- `DEPLOY_KEY`: private SSH key for that account;
- `DEPLOY_KNOWN_HOSTS`: independently verified SSH host-key entry;
- `STATE_VOLUME`: persistent host path or volume mounted at `/var/lib/iao`.

The host must have a supported container runtime, outbound access to required package/model endpoints if enabled, sufficient disk, correct time synchronization, and a backup/restore policy for the state volume. The deployment account must be authorized to manage the worker container and mount the volume. Do not use root SSH where a restricted deployment account is practical.

The worker must be deployed from a pinned commit and image digest. API and worker state paths, identity trust anchor, audit key, and database configuration must be aligned. A standalone worker with a fresh volume is not a valid deployment of the shared queue.

## Deployment acceptance evidence

A deployment may be called active only after evidence from the same authorized host proves all of the following:

1. The image was built from a pinned repository commit and its digest is recorded.
2. The worker container is running under a persistent host-level restart policy or service manager.
3. The mounted state volume is writable by the non-root worker and is the same state store used by the API.
4. `/health`/readiness and the worker heartbeat are healthy after startup; stale heartbeat makes the worker unhealthy.
5. A controlled host/container restart proves the worker returns, reopens the same state, and reports interrupted tasks as `FAILED/PROCESS_INTERRUPTED` (not silently replayed).
6. The operator identity authority and audit chain pass production checks.
7. A real model-provider probe succeeds if generative chat is claimed as available.
8. Independent peer/Tor/libp2p connectivity is tested separately; a worker deployment does not prove a P2P mesh.
9. Logs and image layers contain no secrets; a signed evidence bundle records commit, image digest, host identity, health, restart result, and test results.

Until these host-side checks are completed, the correct status remains `BLOCKED_HOST_REQUIRED`.

## Safety boundary

The worker may execute only signed, authorized, allowlisted tasks. Peer discovery or identity authentication does not grant task execution, storage, administrative, or deployment privileges. No code is executed on third-party machines without explicit consent and an operator-approved enrollment.
