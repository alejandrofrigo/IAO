# Authorized-host worker deployment

This directory is a reproducible host-level runtime package for the existing `python -m omega.task_worker` process. It does not turn GitHub Actions into a daemon and it does not claim that a deployment is active until the acceptance checks in the operations contract are evidenced on the authorized host.

## Files

- `compose.yaml`: single-worker container with persistent named volume, non-root image, restart policy, bounded resources, read-only root filesystem, dropped capabilities, and healthcheck.
- `.env.runtime.example`: non-secret configuration template.

## Operator procedure

1. On the authorized host, checkout a pinned commit.
2. Copy `.env.runtime.example` to `.env.runtime` and inject secrets from the host's approved secret mechanism. Never commit `.env.runtime`.
3. Build and start the container with Docker Compose.
4. Record the image digest, container ID, volume name, and health output.
5. Perform a controlled container restart and verify that the same state volume is reused and interrupted work is marked `FAILED/PROCESS_INTERRUPTED`.
6. Keep deployment status as `BLOCKED_HOST_REQUIRED` until the evidence bundle proves all acceptance items in `docs/operations/build-supervisor-ops-contract.md`.

## Safety boundaries

This package starts only the repository worker. It does not enroll peers, grant capabilities, execute model-generated code, or deploy to third-party hosts. The compose file deliberately does not include SSH, host networking, or privileged mode.
