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
      -e APP_ENV=production \
      -e OMEGA_TOKEN_KEY=${OMEGA_TOKEN_KEY:?set in host secret manager} \
      -e AUDIT_HMAC_KEY=${AUDIT_HMAC_KEY:?set in host secret manager} \
      -e IAO_WORKER_LEASE_SECONDS=60 \
      -e IAO_WORKER_POLL_SECONDS=1 \
      iao:worker python -m omega.task_worker

A dedicated non-root worker image is now defined in `Dockerfile.worker` and is built separately by the container qualification workflow:

    docker build --pull --file Dockerfile.worker -t iao:worker .

The worker entrypoint is `python -m omega.task_worker`. In production it requires separate `OMEGA_TOKEN_KEY` and `AUDIT_HMAC_KEY` values (each at least 32 characters), a previously enrolled active operator root and matching primary-device binding, and a valid identity rollback anchor. The anchor is stored under the persistent state volume at `identity-trust/` by default. Provision the root/device binding through the audited operator bootstrap flow before starting the worker; never put private keys or bootstrap codes in Git or the image. The worker refuses production startup if any check fails. The image build proves packaging only; it does not prove a live deployment.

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
| API and dedicated worker image builds | Added to container qualification workflow; hosted runners are ephemeral |
| Worker production bootstrap | Fail-closed root/device/rollback-anchor preflight implemented; requires operator provisioning and live verification |
| 24/7 persistent execution | BLOCKED_HOST_REQUIRED |
| Production secrets / LLM credentials | BLOCKED_CREDENTIALS_REQUIRED |
| External Tor/libp2p nodes | Not claimed; requires independently authorized nodes |

GitHub Actions may validate this branch, but it must not be represented as a continuously running daemon.

## Gemini and multi-provider model router

The API can use the existing OpenAI-compatible multi-provider router. Gemini is supported through Google's OpenAI-compatible endpoint; this is a real Gemini API call only after the host supplies a valid key and the endpoint succeeds.

Create `/home/iao/.config/iao/llm-providers.json` for the runtime user (or the equivalent `$HOME/.config/iao/llm-providers.json` path):

```json
{
  "providers": [
    {
      "id": "gemini",
      "enabled": true,
      "url": "https://generativelanguage.googleapis.com/v1beta/openai",
      "model": "gemini-2.5-flash",
      "key_env": "GEMINI_API_KEY",
      "priority": 1
    }
  ]
}
```

Load these additional host settings through the secret manager / service environment:

- `IAO_LLM_ROUTER=true`
- `GEMINI_API_KEY` = Gemini API key (secret; never commit or log it)

For more than one provider, add another provider entry with its HTTPS OpenAI-compatible base URL, model, `key_env`, and priority. The router appends `/chat/completions`, uses the named environment variable for the bearer credential, records provider health without storing credentials, and fails closed if every provider fails. A mocked regression test validates the Gemini URL, bearer-header injection, model selection, and secret non-persistence.

**Scope boundary:** this router is currently wired into the API chat adapter. The persistent task worker still executes only its signed read-only tool allowlist; it does not yet dispatch queued chat/model-generation tasks through Gemini. Do not treat the worker-to-LLM stage of the requested end-to-end chain as implemented until a separately authorized queued model capability and its audit/recovery tests are added.
