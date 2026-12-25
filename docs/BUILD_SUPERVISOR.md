# IAO build supervisor — deployment and authority boundary

## Status

**Deployment: BLOCKED_HOST_REQUIRED.** No dedicated, operator-authorized persistent host has been connected or accepted for deployment. GitHub Actions is validation only; hosted runners are ephemeral.

## Two implementations exist and are not interchangeable

The repository currently contains two supervisor implementations:

1. `iao_build.supervisor`, started by `Dockerfile.iao-build-supervisor` through `python -m iao_build`.
   - Uses the `iao_build.Queue` SQLite schema (`tasks` / `audit`).
   - Its `Authorizer` uses an HMAC key from `IAO_AUTH_HMAC_KEY`.
   - The image starts with an empty handler registry and no network listener.
   - This HMAC mechanism is a local test/bootstrap mechanism. It is **not** proof of the enrolled phone's ECDSA signature and must not be represented as primary-device authority.

2. `omega.persistent_build_supervisor`, documented in [PERSISTENT_BUILD_SUPERVISOR.md](PERSISTENT_BUILD_SUPERVISOR.md).
   - Uses a different SQLite schema (`build_tasks` / `build_events`).
   - Requires an injected authorization verifier and fails closed if it is missing.
   - Its current verifier interface receives an authorization digest and sanitized task metadata. The caller must still provide a real, cryptographically verified primary-device authorization path; a digest alone is not a signature.

These implementations currently have separate queues, authorization paths, configuration names and lifecycle entrypoints. Do not point both at the same SQLite database. Do not assume that building or starting the Docker image starts `omega.persistent_build_supervisor`.

## Security requirements before production

A production integration must:

- Verify the primary device's ECDSA proof using the enrolled public key and the existing device-authority/session binding.
- Bind authorization to the exact task kind, canonical payload digest, expiry, nonce and policy version.
- Enforce replay prevention and re-check device revocation/session validity immediately before execution.
- Keep privileged operations behind explicit human approval.
- Preserve the task allowlist, sandbox boundaries, lease fencing, idempotency and sanitized audit trail.
- Keep private keys and session secrets in the host secret store; never place them in Git, image layers or logs.

Until that integration is implemented and covered by negative and end-to-end tests, the HMAC-based image is not an approved production worker for phone-authorized construction tasks.

## Authorized host deployment

The intended first deployment target is a dedicated host controlled by the operator, with a persistent state volume and local service supervision (systemd or Docker restart policy). No Render dependency or paid service is required by the software, but hardware, power and network availability are not guaranteed to be free.

Do not deploy to a third-party account or host without explicit authorization. Do not create a public listener or enable task handlers as a workaround for the missing authority integration.

## Evidence boundary

- Source code and unit tests do not prove a deployed daemon.
- Container build qualification does not prove the container is running.
- A healthcheck proves only the local condition it checks; it does not prove phone authorization, LLM inference, external peers or 24/7 availability.
- GitHub-hosted Actions runners are temporary job environments, not a persistent worker.

Production acceptance requires an authorized host, persistent storage, verified phone-signed task submission, successful task execution, process/host restart recovery, backup restoration, and an availability observation window. Until then: **BLOCKED_HOST_REQUIRED** and **PRIMARY_DEVICE_AUTHORITY_INTEGRATION_PENDING**.
