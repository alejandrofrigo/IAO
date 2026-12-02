# Persistent IAO construction worker

This repository contains a durable SQLite-backed task queue and a dedicated worker process. The worker is designed for a host that is explicitly authorized by the operator; it is not a GitHub Actions daemon.

## What is implemented

- Durable queue with idempotency key, task state, lease owner, lease expiry, and attempt count.
- Fenced lease renewal from the current worker only.
- Heartbeat thread renews each active lease at one-third of the lease period.
- Lease loss is fail-closed: the worker does not publish a result after losing its fence.
- Startup recovery marks interrupted RUNNING/VERIFYING tasks as FAILED; tasks are never replayed automatically.
- Worker execution is restricted to the existing signed/authorized, read-only allowlist.
- Audit events are sanitized and do not persist bearer tokens or secret values.
- Graceful SIGTERM/SIGINT shutdown stops the worker and heartbeat threads.

## Reproducible container

Build from the repository root:

    docker build --pull -t iao:worker .

Run only on a dedicated authorized host with a persistent state volume and secret environment injection. Do not place secrets in the image, Git, or logs.

    docker run --rm \
      --name iao-worker \
      --read-only \
      --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
      --cap-drop=ALL \
      --security-opt=no-new-privileges:true \
      --pids-limit=128 \
      --memory=2g \
      --cpus=2 \
      -v iao-state:/var/lib/iao \
      -e OMEGA_STATE_DIR=/var/lib/iao \
      -e OMEGA_DEV_TOKEN_KEY=${OMEGA_DEV_TOKEN_KEY:?set in host secret manager} \
      -e IAO_WORKER_LEASE_SECONDS=60 \
      -e IAO_WORKER_POLL_SECONDS=1 \
      iao:worker python -m omega.task_worker

The current Dockerfile builds the API image and is intentionally non-root. A production deployment should use a separate worker image entrypoint or an equivalent command override as shown above.

## Host service recommendation

Use a host-level service manager (systemd, supervisord, or an equivalent dedicated process supervisor) to restart the container after a crash or host reboot. The service must be configured with:

- persistent volume backed up independently;
- restricted network policy;
- secret manager or protected environment file with mode 0600;
- log rotation and redaction;
- health checks for the worker heartbeat and queue database;
- one worker instance per state volume unless a deliberate concurrency policy is configured.

## Verification matrix

| Area | Status |
| --- | --- |
| Code and unit tests | Implemented in this branch |
| GitHub Actions validation | Triggered by branch push; hosted runners are ephemeral |
| 24/7 persistent execution | BLOCKED_HOST_REQUIRED |
| Production secrets / LLM credentials | BLOCKED_CREDENTIALS_REQUIRED |
| External Tor/libp2p nodes | Not claimed; requires independently authorized nodes |

GitHub Actions may validate this branch, but it must not be represented as a continuously running daemon.