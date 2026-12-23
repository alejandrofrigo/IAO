# IAOGPT persistent host runbook

This runbook starts the repository's API and task worker under the same process
supervisor. It is for a host owned or explicitly administered by the IAOGPT
operator. It does not enroll the host in a public federation or authorize
remote work.

## Host requirements

- Linux host under the operator's control, with Docker Engine and the Compose
  plugin or Docker CLI.
- Persistent local disk for the Docker volume `iaogpt-state`.
- Inbound TCP 8080 only if the operator intentionally exposes the API; put a
  TLS reverse proxy in front of it for public access.
- No paid provider or third-party host is required by this runbook.

## Build and start

From a checked-out, reviewed repository commit:

```sh
docker build -t iaogpt:local .
docker volume create iaogpt-state
sudo install -d -m 0700 /etc/iao
sudo install -m 0600 /dev/null /etc/iao/iao.env
```

Populate `/etc/iao/iao.env` locally using the operator's secret manager.
Never commit it or paste its values into chat or logs. At minimum, production
startup requires `APP_ENV=production`, `OMEGA_TOKEN_KEY` (at least 32
characters), and `AUDIT_HMAC_KEY` (at least 32 characters). Add the selected
LLM provider's API credential and provider/model settings only when configured.
The application must still pass its primary-device authorization policy;
environment variables do not replace device enrollment or task signatures.

Start the service:

```sh
docker run -d --name iaogpt --restart unless-stopped \
  --publish 127.0.0.1:8080:8080 \
  --mount source=iaogpt-state,target=/var/lib/iao \
  --env-file /etc/iao/iao.env \
  iaogpt:local
```

The container runs `python -m omega.runtime_supervisor`, which starts the API
and independently managed task worker. The API and worker share
`/var/lib/iao`; the worker is not started by GitHub Actions. Docker restarts
the container after host/daemon restart. The volume must not be deleted during
an upgrade.

## Local acceptance checks

```sh
docker inspect --format '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' iaogpt
curl --fail http://127.0.0.1:8080/health/live
docker logs --since 10m iaogpt
```

Verify in the sanitized logs that the API and task worker started and that the
worker heartbeat/readiness is healthy. A live API response alone does not
prove worker readiness, LLM inference, task authorization, or federation.

For restart recovery, record the container health and a harmless authorized
queued-task ID, restart the container, then verify the same durable volume is
mounted, the worker reclaims only expired leases, the task's idempotency key
prevents duplicate effects, and the audit chain remains valid. Do not test with
privileged or external side-effecting tools.

## Scope and production gates

- This container is single-host persistence, not a decentralized network.
- No external peer is dialed or admitted by this runbook. Each peer requires
  its own operator's explicit signed consent and verified identity.
- A configured provider key is not proof of a successful real LLM call.
  Production acceptance must record a real request/response with provider
  identity, model, timestamp, request ID and redacted evidence.
- The current Dockerfile installs Python dependencies from package metadata;
  a fully hash-locked dependency build is still required before claiming
  bit-for-bit reproducibility.
- Back up the Docker volume with the service stopped or with a documented
  SQLite-consistent backup procedure; encrypt backups and test restoration.
- GitHub Actions remain finite CI jobs, not a 24/7 daemon.

Until persistent-host restart, worker recovery, signed task authorization,
real provider inference, audit verification and external-peer acceptance pass,
report deployment as `BLOCKED_HOST_REQUIRED` or the precise failed gate.
