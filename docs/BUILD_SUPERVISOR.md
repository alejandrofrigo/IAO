# IAO persistent build supervisor

This component is code-only and does **not** imply a 24/7 deployment. A dedicated, operator-authorized host is required for persistent execution. Until such a host exists, deployment status is **BLOCKED_HOST_REQUIRED**.

## Guarantees

- SQLite WAL durable queue with unique deduplication keys.
- Lease/heartbeat ownership; expired running tasks are recovered after restart.
- Checkpoints persisted in the queue.
- Bounded concurrency and graceful SIGTERM/SIGINT shutdown.
- HMAC authorization test primitive plus task allowlist; production should bind this to the existing primary-device signature verifier.
- Sanitized audit events and error-type logging; never log secrets, signatures, or payloads.
- Reproducible container definition and healthcheck.

## Safe deployment shape

Use an operator-controlled Linux host with persistent disk, a systemd unit, and a read-only GitHub deploy key or GitHub App token scoped only to the repository operations required by the worker. Keep signing keys in the host secret store, never in Git or logs. Do not run this worker on third-party/shared infrastructure without explicit consent.

## Systemd example

```ini
[Unit]
Description=IAO build supervisor
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory=/opt/iao
ExecStart=/usr/bin/python3 -m iao_build.supervisor
Restart=always
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/lib/iao
```

The module intentionally has no default handler wiring or network listener: integration with the existing device-authority and GitHub adapter must be explicit and reviewed. GitHub Actions may validate or trigger bounded jobs, but hosted runners are ephemeral and are not a daemon.

## Container runtime

Build and run only on an operator-authorized host with a persistent volume:

    docker build -f Dockerfile.iao-build-supervisor -t iao-build-supervisor:local .
    docker volume create iao-build-state
    docker run -d --name iao-build-supervisor \
      --restart unless-stopped \
      --read-only \
      --cap-drop=ALL \
      --security-opt=no-new-privileges:true \
      -e IAO_AUTH_HMAC_KEY='provided-by-host-secret-store' \
      -v iao-build-state:/var/lib/iao \
      iao-build-supervisor:local

The image now starts the supervisor entrypoint and persists SQLite state in `/var/lib/iao`; the healthcheck validates the queue database. The default process has no registered handlers, listener, shell execution, provider call, or remote-node enrollment. That fail-closed posture is intentional: wiring the existing primary-device verifier and reviewed handlers remains a separate integration step.

A container build or GitHub Actions run is validation evidence only. It is not persistent execution, 24/7 availability, or proof of external federation.