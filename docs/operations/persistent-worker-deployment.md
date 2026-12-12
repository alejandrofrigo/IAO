# Persistent IAO build worker: dedicated-host deployment contract

This document defines the reproducible deployment boundary for the persistent IAO build worker. It is intentionally fail-closed: GitHub Actions validates the package, but hosted runners are ephemeral and are not the 24/7 runtime.

## Runtime boundary

The worker may run only on a dedicated host explicitly authorized by the operator. It must not execute tasks on third-party machines, discovered peers, or CI runners outside the validation job.

Required host properties:

- persistent local storage for the durable queue, leases, checkpoints and audit log;
- a container runtime with restart policy support;
- a system service or equivalent supervisor that restarts the container after host reboot;
- outbound network access for the configured control plane and artifact sources;
- operator-managed secret injection; secrets must never be committed or printed.

When no such host is connected, the deployment state is **BLOCKED_HOST_REQUIRED**.

## Container contract

The image must be reproducible from the repository and must:

1. run as a non-root user;
2. use a read/write volume only for the durable state directory;
3. expose a read-only health endpoint or command that reports queue, lease and heartbeat state without secrets;
4. exit non-zero when primary-device authorization is missing or invalid;
5. stop accepting new work during shutdown and finish or checkpoint the current lease;
6. keep concurrency bounded by configuration and reject unbounded values;
7. write structured audit events with secret redaction and stable task IDs.

Example environment names (values are injected on the host, never committed):

- `IAO_STATE_DIR`
- `IAO_WORKER_CONCURRENCY`
- `IAO_BUILD_AUTHORIZATION_DIGEST` (temporary integration gate only)
- `IAO_PRIMARY_DEVICE_PUBLIC_KEY` (production authority)
- `IAO_ALLOWED_TASKS`

## systemd example

The unit below is a template. It is not a deployment claim; the operator must install it on an authorized host and provide the real environment values through a protected environment file.

```ini
[Unit]
Description=IAO persistent build worker
After=docker.service
Requires=docker.service

[Service]
Type=simple
Restart=always
RestartSec=5
EnvironmentFile=/etc/iao/worker.env
ExecStart=/usr/bin/docker run --rm \
  --name iao-build-worker \
  --user 10001:10001 \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --pids-limit=256 \
  --memory=2g \
  --cpus=2 \
  -v /var/lib/iao-worker:/var/lib/iao-worker \
  -e IAO_STATE_DIR=/var/lib/iao-worker \
  -e IAO_WORKER_CONCURRENCY \
  -e IAO_BUILD_AUTHORIZATION_DIGEST \
  -e IAO_PRIMARY_DEVICE_PUBLIC_KEY \
  -e IAO_ALLOWED_TASKS \
  ghcr.io/alejandrofrigo/iao-worker:PINNED_DIGEST
ExecStop=/usr/bin/docker stop --time=30 iao-build-worker

[Install]
WantedBy=multi-user.target
```

The image reference must be replaced by a content digest produced by the release workflow. A mutable tag is not sufficient for production evidence.

## Acceptance gates

A deployment can be marked operational only after all of the following are independently evidenced:

- container starts with valid primary-device authorization;
- health reports a fresh heartbeat and a durable queue;
- enqueue is idempotent for the same task identity;
- a lease expires and is recovered after a forced restart;
- checkpoint state survives container replacement;
- concurrency never exceeds the configured limit;
- shutdown leaves no task in an unowned running state;
- audit output is redacted and includes task ID, state transition and receipt;
- the host restarts and the worker resumes without ChatGPT or an open browser session.

GitHub Actions may execute these checks in CI, but a green CI run is not evidence of 24/7 persistence or public connectivity.
