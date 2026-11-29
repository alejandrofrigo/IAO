# IAO production runtime and autonomous construction

## Runtime topology

`compose.production.yaml` runs the API under the process supervisor inside a
container with `restart: unless-stopped` and a durable `iao-state` volume.
The API serves the public control plane. A separate Compose service,
`iao-construction-worker`, runs under its own process supervisor and shares
the persistent state volume. It is independent of the API/OIDC lifespan, so a
production authentication outage does not stop autonomous diagnostics or
proposal generation. The API's in-process worker flags are disabled in Compose
to prevent duplicate consumers. The dedicated worker starts:

1. The read-only autonomous core and its maintenance scheduler.
2. The cognitive worker, when a valid model adapter is configured.
3. The deterministic construction planner, regardless of model availability;
   it submits one idempotent repository-analysis objective per UTC day. Without
   a model adapter, the proposal remains durably queued and is not executed.

The planner is advisory. It cannot edit source files, execute shell commands,
grant itself permissions, merge pull requests, or deploy. A model response is
untrusted data and must pass the cognitive proposal validator.

## Autonomous core concurrency boundary

The JSON-backed autonomous core uses POSIX flock files in its state
directory to serialize task submissions, claims, scheduler updates, recovery,
 and audit appends across local processes. A separate lifetime worker lease
 prevents a second core worker from starting and prevents recovery from
 re-queuing tasks while a live worker owns the state. These locks are released
 by the operating system when a process exits or is terminated.

This is a **single-host, shared-local-filesystem** coordination mechanism. All
 processes using the same core state directory must see the same lock files on
 a filesystem with reliable POSIX advisory-lock semantics. It is not a
 multi-host distributed lock and must not be treated as one on arbitrary NFS,
 object storage, or independently mounted volumes. Multi-host autonomous-core
 workers require a transactional shared database/lease backend and dedicated
 cross-host fencing before they can be enabled. The current Compose topology
 remains one dedicated worker sharing one local persistent volume.

## Required operator configuration

The host must provide these values through a protected environment/secret
manager before enabling production inference; never commit them to Git. Compose
defaults the model adapter to disabled so CI and offline image builds remain
possible. The dedicated worker still runs the read-only maintenance core and
queues deterministic construction proposals; model-backed proposal processing
stays disabled until a provider is configured:

- `OMEGA_TOKEN_SIGNING_KEY`: legacy runtime secret placeholder; production API
  authentication is separately fail-closed until OIDC integration is complete.
- `AUDIT_HMAC_KEY`: at least 32 bytes of high-entropy secret material.
- `IAO_CORS_ORIGINS`: exact public chat origin(s), comma separated.
- `MODEL_PROVIDER`: one of `openai`, `anthropic`, `gemini`, `groq`.
- `MODEL_ID`: provider-supported model identifier.
- `MODEL_API_KEY`: provider API credential.
- Optional `MODEL_TIMEOUT_SECONDS` and `MODEL_MAX_OUTPUT_TOKENS`.

Use a persistent Linux host with Docker Compose and enough storage for the
state volume. The container has no writable application filesystem except
its dedicated state volume and bounded temporary filesystem.

## Qualification and launch sequence

1. Complete and configure an OIDC authorization-code flow and trusted issuer
   integration. The current API deliberately raises
   `PRODUCTION_OIDC_AUTH_NOT_IMPLEMENTED` in production mode. Do not bypass it
   with a development HMAC key or weaken the production guard.
2. Configure the secrets above in the host secret manager.
3. Back up the existing IAO state volume before any migration or deployment.
4. Build and start the approved release with
   `docker compose -f compose.production.yaml up -d --build`.
5. Verify `/health/live`, `/health/ready`, the cognitive worker heartbeat,
   construction planner state, database/audit integrity, and provider identity.
6. Keep the release in degraded status until OIDC, device-bound operator
   identity, privileged command authorization, and independent federation
   acceptance tests pass.

GitHub Actions are build/test runners, not a persistent IAO production host.
A successful container build is not a deployment, and a successful test suite
is not evidence of 24/7 uptime or connected federation peers.

## Recovery and operations

- Docker's restart policy restarts both API and worker containers. The dedicated
  worker's process supervisor restarts a failed child, and the worker rewrites
  its heartbeat after recovery. The API reads that heartbeat from the shared
  persistent volume; a stale heartbeat is reported as stopped/degraded.
- SQLite and task state live under `/var/lib/iao`; back up the volume before
  upgrades and verify the audit chain after restore.
- A stale or failed cognitive lease must be visible in readiness. Do not replay
  tasks with unknown execution outcomes.
- Keep OIDC, model, audit, and device secrets outside source control and redact
  them from logs.

### Cognitive lease fencing

Every cognitive task claim receives a fresh, cryptographically random per-attempt
lease token. Renewal and completion must present both the worker identity and
that exact token, and must occur before the lease expires. Reclaiming an expired
task rotates the token, so a delayed model response from an earlier attempt is
rejected even if the same worker process identifier is reused. The token is
internal queue authority: it is not returned by owner-scoped task-read APIs or
exposed in public status snapshots. Existing SQLite databases add the nullable
column through an additive migration; active pre-migration leases cannot be
completed after upgrade and must expire/recover under the new fencing contract.
