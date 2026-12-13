# Persistent IAO build supervisor

The module omega.persistent_build_supervisor is the durable construction queue for an authorized persistent host. It is not a GitHub Actions daemon and it does not assume that ChatGPT is running.

## Guarantees

- SQLite queue on the persistent state volume with WAL and synchronous=FULL.
- Deduplication by explicit dedupe_key or deterministic task digest.
- Lease ownership, periodic heartbeats and automatic requeue after lease expiry.
- Checkpoints persisted before completion.
- Bounded concurrency (1..4).
- Allowlisted task kinds only: self_check, capability_scan, improvement_plan.
- Sanitized error codes and structured events; secrets are never written by the supervisor.
- SIGTERM/SIGINT stop request; the current task is fenced by its lease and is recoverable after restart.

## Current scope

The supervisor persists and coordinates authorized construction tasks. The default handlers are deliberately no-op acceptance handlers until each task kind is wired to a signed, sandboxed implementation. This is safer than executing arbitrary repository code or model-generated code.

The queue must be fed only by the existing operator/device-authority path. A task authorization digest is metadata, not a substitute for signature verification; the enqueue caller remains responsible for verifying the primary device signature, policy version, expiry and human approval for privileged actions.

## Host deployment

Run it only on a dedicated, authorized Linux host with the existing /var/lib/iao persistent volume:

    python -m omega.persistent_build_supervisor

Recommended environment:

- IAO_STATE_DIR=/var/lib/iao
- IAO_BUILD_MAX_CONCURRENCY=1
- IAO_BUILD_LEASE_SECONDS=120
- IAO_BUILD_HEARTBEAT_SECONDS=20

The host must be supervised by a local service manager (systemd, OpenRC or an equivalent container restart policy) and must retain the state volume across restarts. No GitHub secret, API key or operator credential belongs in Git or logs.

## Evidence status

- Code: implemented on an isolated branch.
- Unit tests: added; CI must execute them.
- Container: the existing worker image is the intended packaging target; the entrypoint still needs to be wired to this supervisor in a follow-up change.
- Persistent deployment: BLOCKED_HOST_REQUIRED until an authorized host, persistent state volume, enrolled root/primary device and production secrets exist.
- External federation and real LLM exchange: not claimed by this change.
