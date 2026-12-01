# IAO process supervision

The production API is launched as a child process of `python -m omega.supervisor`.
The supervisor is distinct from the in-process cognitive guardian:

- the cognitive guardian restarts a worker thread while the API process remains alive;
- `omega.supervisor` restarts the API process after a non-zero exit;
- the container runtime restarts the supervisor/container after a supervisor or host-level failure, subject to the host's own service policy.

## Durable state and single-instance fencing

Set `IAO_SUPERVISOR_STATE_DIR` to a directory on persistent storage. Production
Compose sets it to `/var/lib/iao/supervisor`, under the named `iao-state` volume.

The supervisor takes a non-blocking OS file lock in `supervisor.lock`. A second
supervisor using the same state directory fails closed with
`SUPERVISOR_ALREADY_RUNNING`. The lock is released by the OS if the process dies.

The supervisor atomically replaces `status.json` and appends fsynced JSON Lines
records to `events.jsonl`. Records include state, supervisor PID, timestamp,
restart count, and relevant child PID/exit code. They intentionally omit command
records include state, supervisor PID, timestamp, restart count, and relevant child PID/exit code. They omit command arguments;
operators should treat the state directory as operational metadata.

## Restart and shutdown policy

`IAO_SUPERVISOR_MAX_RESTARTS` bounds restarts within the configured in-memory
window; production explicitly sets it to `unlimited`, while Docker's
`restart: unless-stopped` policy is responsible for restarting a failed
supervisor/container. Backoff is capped at five seconds. This is a recovery
policy, not a guarantee of uninterrupted service or 24/7 availability.

The API child is started in its own process group. SIGTERM/SIGINT are forwarded
to that group, with a bounded grace period and SIGKILL fallback. The process
supervisor does not claim to recover a failed physical host; that requires a
persistent Linux host and an independently configured host service manager.

## Verification boundary

Unit tests cover restart limits, clean exit, signal forwarding, durable state,
and single-instance locking. They must still run in CI or on the target Linux
host before this change is qualified. A successful GitHub write is not evidence
that the container has been built, deployed, or is running.
