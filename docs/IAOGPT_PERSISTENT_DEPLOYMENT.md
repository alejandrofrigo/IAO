# IAOGPT persistent production deployment

This repository owns the deployment logic. GitHub-hosted Actions validates the
stack and can deploy an exact commit over pinned SSH. It does not pretend that
a temporary Actions runner is a 24/7 server.

## What is automated

1. GitHub Actions checks Python syntax and validates the production Compose model.
2. An explicitly authorized `workflow_dispatch` connects to the configured host
   using a pinned SSH host key.
3. The remote host fetches and checks out the exact workflow commit, verifies the
   repository origin, and runs `tools/deploy_persistent_onion.py`.
4. The controller validates production secrets, the existing named state volume,
   the operator/root + primary-device identity databases and their independent
   rollback anchor before starting services.
5. It builds and starts API + Tor, validates the v3 onion address through Tor
   SOCKS5, starts the dedicated worker, and requires the complete API readiness
   gate before reporting a successful deployment.

The old `[self-hosted, linux, x64, iaogpt-persistent]` Actions runner is no longer
required. A GitHub-hosted runner performs only the orchestration; the persistent
host remains the runtime.

## One-time host contract

The host must be an always-on Linux machine with Docker Engine and the Docker
Compose plugin, Git, Python 3.12+, outbound access to GitHub and Tor, and a
persistent filesystem. The SSH account must be able to run Docker and read the
protected configuration under `/etc/iao`. The deployment does not create a
replacement operator identity or silently initialize an empty identity volume.

Required files on the host (permissions should be 0600, owned by the deployment
account or root as appropriate):

- `/etc/iao/api.env`: `APP_ENV=production`, matching `OMEGA_TOKEN_KEY` and
  `AUDIT_HMAC_KEY` values (at least 32 characters), plus the API's production
  configuration.
- `/etc/iao/worker.env`: same `OMEGA_TOKEN_KEY` and `AUDIT_HMAC_KEY` values.
- `/etc/iao/llm-providers.json`: valid JSON provider configuration with secrets
  referenced through environment variables, never embedded in the repository.
- Existing Docker volume named by `IAOGPT_STATE_VOLUME`, containing the
  previously enrolled operator identity, primary device, federation key, and
  valid identity rollback anchor.
- The operator identity and primary phone enrollment must already have been
  completed through the supported authority flow. An empty volume is rejected.

## GitHub Actions configuration

Configure these repository Actions secrets:

- `IAOGPT_DEPLOY_HOST`: hostname or IP of the persistent host (no user or port).
- `IAOGPT_DEPLOY_USER`: SSH account.
- `IAOGPT_DEPLOY_SSH_KEY`: private SSH key for that account.
- `IAOGPT_DEPLOY_KNOWN_HOSTS`: verified `known_hosts` line for that host.

Configure these repository Actions variables:

- `IAOGPT_STATE_VOLUME`: exact existing Docker volume name; never a new empty volume.
- `IAOGPT_DEPLOY_PATH` (optional): absolute checkout path, default `/opt/iaogpt`.
- `IAOGPT_DEPLOY_PORT` (optional): SSH port, default `22`.

The workflow does not print secrets. Host-key checking is strict; it never uses
`StrictHostKeyChecking=no`. The deploy job is manual and requires the explicit
`authorize_production_deploy=true` input. This prevents an ordinary pull request
or push from restarting production.

## Readiness and evidence

A deployment is successful only if all API production gates pass, including
persistent storage, operator/root + primary device, dedicated worker heartbeat,
configured model provider, federation discovery workers, and at least two
independent GPT peers with successful exchanges in the 24-hour evidence window.
The controller prints the onion origin, verified identity fingerprint metadata,
and service states. A merely live API or a running container is not production
readiness.

If a gate fails, deployment exits non-zero and prints the blocking gate names.
It does not manufacture peer acceptance, operator identity, secrets, or a
persistent host.

## Exact boundary

This repository can build, validate, and orchestrate deployment. It cannot
create an always-on external machine, register an SSH host key, or populate
GitHub repository secrets/variables without authorized infrastructure access.
Those are environment bootstrap facts, not code tasks. No paid provider is
selected or provisioned by this workflow.
