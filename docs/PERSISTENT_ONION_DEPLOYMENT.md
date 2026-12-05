# IAOGPT persistent onion deployment

## Purpose

This deployment path runs the existing API, dedicated worker and Tor v3 hidden
service as restartable Docker Compose services on an already-provisioned,
always-on Linux host. GitHub Actions is only the authorized deployment
controller; the services continue running on the host after the Actions job
ends.

## Required host boundary

The workflow targets a self-hosted GitHub Actions runner with all four labels:

- `self-hosted`
- `linux`
- `x64`
- `iaogpt-persistent`

That runner must be installed by an authorized operator on the persistent host.
It must have Docker Engine, the Docker Compose plugin, network access to build
the images and Tor, and permission to manage the IAOGPT Compose project. This
repository does not create a virtual machine or silently install a remote
runner. GitHub-hosted runners are not suitable because they are destroyed when
the job finishes.

## Required pre-existing host configuration

The host must already contain:

- `/etc/iao/api.env` with `APP_ENV=production`, `OMEGA_TOKEN_KEY` and
  `AUDIT_HMAC_KEY` (both at least 32 characters);
- `/etc/iao/worker.env` with the same token and audit keys;
- `/etc/iao/llm-providers.json` containing valid JSON;
- `IAOGPT_STATE_VOLUME` set in the self-hosted runner environment to the exact name of the existing Docker state volume (Compose treats it as external and will never create a replacement); optional `IAOGPT_TOR_VOLUME` may name the persistent Tor volume;
- the existing Docker state volume, with the enrolled
  operator root, primary device, federation Ed25519 key and rollback anchor;
- sufficient persistent disk space and outbound Tor connectivity.

The API and worker token/audit keys must match. Secrets stay on the host and
are not written into GitHub artifacts or repository files.

## Identity preservation and fail-closed behavior

Before starting any service, `tools/deploy_persistent_onion.py`:

1. validates Docker, Compose and the production configuration files;
2. requires `IAOGPT_STATE_VOLUME` and treats that exact volume as external, refusing to create or substitute it;
3. mounts that volume read-only into a one-shot verifier;
4. checks SQLite integrity for the operator/device identity databases;
5. verifies exactly one active operator root and one bound primary device;
6. verifies the existing Ed25519 federation key and authenticates the
   identity rollback anchor against the live identity databases;
7. stops without deploying if any identity file, anchor, key, or database is
   missing, mismatched, pending, or invalid.

It does not call the identity key generator, bootstrap an operator, enroll a
new primary device, rewrite the identity databases, or initialize a new
rollback anchor. The Tor hidden-service key is separate and is persisted in
the dedicated `iao-tor-state` volume.

After the existing identity passes verification, the workflow builds the
images, starts API and Tor, reads the generated v3 onion hostname, and writes
only the public onion origin and explicit peering opt-in into
`/etc/iao/api.env`. It then restarts the API/Tor services, starts the
dedicated worker, and probes `/health/live` through Tor's SOCKS5 proxy to the
onion hostname. The host-side env file is kept mode 0600.

## Dispatch and acceptance

Run **Actions → IAOGPT persistent onion deployment → Run workflow** and set
`authorize_production_deploy=true). The job will remain queued if no matching
self-hosted persistent runner is online; that is an infrastructure blocker,
not a successful deployment.

A successful run proves that the API, Tor onion service and worker are running
on that persistent host and that the onion endpoint answered the liveness
probe. It does not by itself prove that external GPT nodes accepted IAOGPT.
Peer enrollment, signed handshakes, independent-node exchanges and
`/health/ready` remain separate acceptance gates.
