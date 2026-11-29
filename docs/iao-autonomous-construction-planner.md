# IAO autonomous construction planner

The autonomous construction planner is a bounded bridge between the read-only
repository gap scanner and IAO's durable cognitive proposal queue.

## Runtime behavior

The dedicated `iao-construction-worker` process starts the deterministic planner
independently of the public API. It reads the repository gap report and submits
at most one proposal task per UTC day, even when no model credentials are
configured. The queue's owner-scoped idempotency key prevents duplicate daily
tasks after process restarts. Without a model adapter, tasks remain durably
queued; when an adapter is configured, the cognitive worker may turn a task
into a validated proposal. The proposal
is advisory and untrusted. It cannot write repository files, run shell commands,
invoke tools, alter policy, merge pull requests, or deploy. A human-reviewed
engineering workflow remains mandatory for source changes and privileged
operations.

## Required runtime configuration

- A persistent Linux host or equivalent long-running service.
- A durable writable `IAO_STATE_DIR` volume.
- A configured `MODEL_ADAPTER`, `MODEL_PROVIDER`, `MODEL_ID` and runtime
  secret `MODEL_API_KEY`.
- Valid production authentication before enabling protected production routes.
- `IAO_COGNITIVE_WORKER_ENABLED=true` and
  `IAO_CONSTRUCTION_PLANNER_ENABLED=true`.

The worker has its own Docker restart policy, supervisor state, and heartbeat
healthcheck; it does not depend on the API container starting. The API and worker
share the durable state volume and therefore must run as one coordinated
single-host deployment. The planner is not active merely because its code is present in GitHub. The
current production API intentionally refuses startup of protected services
until OIDC authentication is implemented and configured. GitHub Actions runners
and static Pages are not persistent worker hosts.

## Evidence and limits

A queued task proves only that the planner submitted an advisory objective.
A `PROPOSED` cognitive task proves only that a model response passed the
proposal protocol validator. Neither proves source changes, passing tests,
production deployment, external node connectivity, or 24/7 availability.
