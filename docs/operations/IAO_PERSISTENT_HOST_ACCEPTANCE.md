# IAO persistent-host acceptance gates

Status: **BLOCKED_HOST_REQUIRED**. This run did not connect to, provision, or deploy on a host.

This runbook defines the evidence required before the persistent build supervisor may be called operational. It does not grant deployment authority, enroll a peer, or authorize privileged task execution.

## Authority gate — mandatory before starting a worker

- [ ] The operator controls the dedicated host and explicitly authorizes this deployment.
- [ ] The enrolled primary phone public key is obtained through the established identity-binding flow; no key is copied from logs or guessed.
- [ ] The task verifier validates the actual device signature, not an HMAC, digest, or caller-provided boolean.
- [ ] The signature covers a canonical encoding of task kind, exact payload digest, task ID, nonce, expiry, and policy version.
- [ ] Nonces are durably consumed; expired, replayed, revoked, wrong-device, wrong-policy, and payload-tampered requests are rejected.
- [ ] Revocation/session validity is checked again immediately before the handler begins.
- [ ] The handler registry is an explicit allowlist. Unknown task kinds fail closed.
- [ ] Privileged operations require a separate human approval record.
- [ ] No handler executes arbitrary shell, repository content, or model-generated code.

**Stop condition:** if any item above is unchecked, keep the worker disabled and do not expose a task-submission listener.

## Host and storage gate

- [ ] Host OS, owner, architecture, resource limits, and maintenance responsibility are recorded.
- [ ] State directory is on a persistent local volume, outside the repository checkout.
- [ ] State directory and secret files are owned by the service account and have restrictive permissions.
- [ ] Backups are encrypted, versioned, stored separately, and restore-tested.
- [ ] Clock synchronization is healthy; lease decisions use a monotonic clock within a process and persisted UTC deadlines across restarts.
- [ ] Host firewall exposes no management or task port publicly unless a separately reviewed authenticated ingress is required.
- [ ] Container runs as non-root, drops unnecessary capabilities, uses a read-only root filesystem where supported, and has CPU, memory, PID, and disk limits.
- [ ] Container image is pinned by immutable digest; build provenance and dependency lockfiles are retained.
- [ ] Docker restart policy or systemd restart policy is configured by the operator; neither substitutes for durable queue recovery tests.

Do not place credentials in Git, image layers, command-line arguments, CI artifacts, or application logs. Use the host's secret store or protected environment-file mechanism.

## Queue and worker acceptance

Run these tests against a disposable copy of the persistent state volume before production:

1. Submit one correctly signed allowlisted task. Verify exactly one accepted queue record and one audit event.
2. Submit the same idempotency key again. Verify deduplication returns the original task and does not create a second execution.
3. Submit altered payload bytes with the original signature. Verify rejection.
4. Submit expired, replayed, revoked-device, wrong-policy, and unknown-task requests. Verify fail-closed rejection and sanitized audit codes.
5. Kill the worker after a checkpoint. Restart it with the same volume. Verify the task resumes from the last durable checkpoint.
6. Let a lease expire while a worker is paused. Verify fencing prevents the stale worker from committing success or performing a post-lease side effect.
7. Run concurrent workers above the configured limit. Verify the limit is never exceeded.
8. Send SIGTERM during a task. Verify intake stops, the active task reaches a safe checkpoint or is left recoverable, and the process exits within the configured grace period.
9. Restore a backup to a clean host/volume. Verify queue integrity, audit continuity, identity binding, and absence of plaintext secrets.
10. Observe the service through a documented availability window and retain timestamped health, restart, queue-depth, lease-expiry, and backup-restore evidence.

A unit test, loopback test, container build, or GitHub Actions success does not replace these host-level tests.

## Required evidence bundle

For each acceptance run, retain a signed or otherwise tamper-evident bundle containing:

- source commit SHA and immutable image digest;
- host identifier that does not expose private addressing or secrets;
- test plan version and test results;
- queue state summary and audit-event hashes;
- restart and recovery timestamps;
- backup and restore verification hashes;
- health and resource metrics over the observation window;
- primary-device authorization test outcomes;
- operator approval and deployment change record.

Redact tokens, private keys, bearer values, private payloads, and personal data before export. Evidence must not contain secret material.

## Status vocabulary

- **CODE_PRESENT** — source exists; runtime behavior not yet established.
- **TESTED_CI** — named tests passed on the stated commit in CI.
- **CONTAINER_BUILT** — image built and digest recorded; not deployed.
- **HOST_DEPLOYED** — operator-authorized host is running the pinned image.
- **RECOVERY_VERIFIED** — restart, lease fencing, checkpoint recovery, and backup restoration passed on that host.
- **PERSISTENT_OPERATION_VERIFIED** — the host completed the documented availability observation window with signed-task execution and monitoring evidence.
- **BLOCKED_HOST_REQUIRED** — no authorized persistent host is connected or accepted.
- **PRIMARY_DEVICE_AUTHORITY_INTEGRATION_PENDING** — real primary-device signature verification is not wired end-to-end.

Never infer a later status from an earlier one. In particular, **TESTED_CI** and **CONTAINER_BUILT** do not imply **HOST_DEPLOYED** or 24/7 availability.

## Current repository boundary

The current repository documentation identifies two non-interchangeable supervisors:

- `iao_build.supervisor`, started by `Dockerfile.iao-build-supervisor`, uses an HMAC-based bootstrap authorizer and an empty handler registry.
- `omega.persistent_build_supervisor` uses a separate SQLite schema and an injected verifier; its default handlers are no-op acceptance handlers until real signed, sandboxed implementations are wired.

Do not point both at the same database and do not treat an authorization digest as a phone signature. The production image must not be switched to the omega entrypoint until the real primary-device verifier and handler allowlist are integrated and tested.

## Cost and deployment boundary

The software design does not require Render or a mandatory paid platform. A host owned and operated by the project may use Docker Engine or systemd, but hardware, power, connectivity, backups, and maintenance may still cost money. No third-party host, paid service, public ingress, or deployment is authorized by this document.

GitHub-hosted runners are finite CI jobs, not a persistent daemon. Use Actions only for bounded validation and evidence publication; do not create infinite workflow loops.
