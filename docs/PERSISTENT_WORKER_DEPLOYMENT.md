# Persistent IAO construction worker

This repository contains a durable SQLite-backed task queue and a dedicated worker process. The worker is designed for a host that is explicitly authorized by the operator; it is not a GitHub Actions daemon.

## What is implemented

- Durable queue with idempotency key, task state, lease owner, lease expiry, and attempt count.
- Fenced lease renewal from the current worker only.
- Heartbeat thread renews each active lease at one-third of the lease period.
- Lease loss is fail-closed: the worker does not publish a result after losing its fence.
- Startup recovery marks interrupted RUNNING/VERIFYING tasks as FAILED; tasks are never replayed automatically.
- Worker tool execution is restricted to the signed/authorized read-only allowlist; a separate `chat.generate` path is available only to an active operator session cryptographically bound to the primary phone.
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

**Queued-chat integration:** `POST /v1/chat` now accepts `execution_mode: "queued"` for an authenticated operator session with a valid primary-phone proof. The API persists the request with an idempotency key and session/device binding; the worker revalidates that binding, invokes the configured model adapter, persists the conversation reply, and records task/model audit evidence. The model remains non-authoritative and cannot invoke tools. Automated tests cover the signed submission contract with fake authorities and the complete queue→worker→model→audited-result path. A live Gemini response still requires a real key and network access.

## Production host: exact configuration and startup

The API and worker must share the **same** durable volume at `/var/lib/iao`. Their environment variable names differ, so set both state/corpus pairs explicitly.

Create two protected environment files (mode `0600`):

`/etc/iao/api.env`:
```dotenv
APP_ENV=production
OMEGA_TOKEN_KEY=<random-secret-at-least-32-characters>
AUDIT_HMAC_KEY=<independent-random-secret-at-least-32-characters>
IAO_STATE_DIR=/var/lib/iao
IAO_CORPUS_DIR=/app/knowledge
IAO_IDENTITY_ROLLBACK_DIR=/var/lib/iao/identity-trust
IAO_LLM_ROUTER=true
GEMINI_API_KEY=<Gemini-API-key>
IAO_OPERATOR_BOOTSTRAP_CODE=<one-time-random-code-at-least-32-characters>
IAO_OPERATOR_BOOTSTRAP_EXPIRES_AT=<future-Unix-epoch-seconds>
```

`/etc/iao/worker.env`:
```dotenv
APP_ENV=production
OMEGA_TOKEN_KEY=<same-token-secret-as-api>
AUDIT_HMAC_KEY=<same-audit-secret-as-api>
OMEGA_STATE_DIR=/var/lib/iao
OMEGA_CORPUS_DIR=/app/knowledge
IAO_IDENTITY_ROLLBACK_DIR=/var/lib/iao/identity-trust
IAO_WORKER_LEASE_SECONDS=60
IAO_WORKER_POLL_SECONDS=1
IAO_LLM_ROUTER=true
GEMINI_API_KEY=<same-Gemini-API-key>
```

The operator bootstrap code is temporary: after the phone completes the signed root/device bootstrap, remove `IAO_OPERATOR_BOOTSTRAP_CODE` and its expiry from `api.env`, then recreate the API container. Generate independent random values for the token and audit keys. Keep the operator root/device private keys on the phone; the recovery code is submitted only during the signed bootstrap/recovery flow and must be kept offline. Do not set `IAO_DEVICE_ENROLLMENT_CODE` unless separately enabling the standalone device-enrollment flow.

Create the Gemini provider file at `/etc/iao/llm-providers.json` with the configuration in the previous section. Keep it readable only by the deployment operator; mount it read-only into the API container. The Gemini key and provider configuration must be injected into both API and worker processes: synchronous chat is handled by the API adapter, while signed queued chat is executed by the persistent worker.

Build and start the two long-lived services from the repository root:

```sh
docker build --pull -t iao-api:production -f Dockerfile .
docker build --pull -t iao-worker:production -f Dockerfile.worker .
docker volume create iao-state
docker run -d --name iao-api --restart unless-stopped -p 8080:8080 \
  --env-file /etc/iao/api.env \
  -v iao-state:/var/lib/iao \
  -v /etc/iao/llm-providers.json:/home/iao/.config/iao/llm-providers.json:ro \
  iao-api:production
docker run -d --name iao-worker --restart unless-stopped \
  --env-file /etc/iao/worker.env \
  -v iao-state:/var/lib/iao \
  -v /etc/iao/llm-providers.json:/home/iao/.config/iao/llm-providers.json:ro \
  iao-worker:production
```

Before exposing the public chat, complete the signed operator-root + primary-phone bootstrap through `POST /v1/operator/bootstrap`. Until then `/health/live` may be 200, but `/health/ready` must remain 503 with `PRODUCTION_ROOT_AND_PRIMARY_DEVICE_REQUIRED`; the worker must refuse to start. After enrollment, verify `/health/ready`, worker heartbeat, queue DB, audit-chain validity, and perform a controlled restart while observing the same volume and identity rollback anchor.

### CI and automated tests

From the checkout containing the latest branch commits:

```sh
git fetch origin
git switch feat/persistent-worker-heartbeat-20261202
git pull --ff-only origin feat/persistent-worker-heartbeat-20261202
python -m pip install -e ".[dev]"
python -m ruff check apps/api/main.py omega/device_authority.py omega/operator_identity.py omega/service.py omega/store.py omega/task_worker.py omega/llm_router.py tests/test_production_api.py tests/test_device_authority_permissions.py tests/test_operator_identity.py tests/test_llm_router.py tests/test_task_worker.py tests/test_queued_chat.py tests/test_queued_chat.py
python -m pytest -q
docker build --pull -t iao-api:qualification .
docker build --pull -f Dockerfile.worker -t iao-worker:qualification .
```

Then push the branch to trigger the repository's `push` / `pull_request` Actions workflow and verify both jobs green for the exact new head SHA. A local pass is not a substitute for hosted CI, and an image build is not a live-host acceptance test.

### External federation test prerequisites

Each of the two remote peers must be a separately operated, explicitly consenting IAO node with: (1) its own persistent Ed25519 private identity key and published public identity/fingerprint; (2) either a stable public HTTPS origin with valid TLS, or a v3 onion service reachable through Tor, exposing `/fed/v1/identity`, `/fed/v1/publication`, `/fed/v1/handshake`, and `/fed/v1/message`; (3) `IAO_FEDERATION_PUBLIC_PEERING=true` and an exact `IAO_FEDERATION_PUBLIC_ORIGIN` (HTTPS origin or `http://<56-character-v3-id>.onion`); (4) for onion transport, PySocks installed (included in the `tor` extra) and a local Tor SOCKS5 listener configured with `IAO_TOR_SOCKS_HOST` (default `127.0.0.1`) and `IAO_TOR_SOCKS_PORT` (default `9050`); (5) a live process, persistent peer/trust state, and inbound/outbound connectivity; and (6) explicit operator approval on both sides for the peer identity and exact capabilities to exchange. Run signed challenge/response in both directions, persist the peer trust records, send and receive signed messages in both directions, revoke the peer, restart both services, and verify revocation remains effective with audit evidence on both nodes. The code path and mocked transport tests do not establish that two live onion services are reachable; that acceptance test remains outstanding until independently operated peers complete it. A reachable URL, discovery result, or self-published identity alone is not an authorized peer or proof of assimilation.

### Signed queued-chat request contract

The public chat endpoint accepts `execution_mode: "queued"` only for an authenticated operator session bound to the active primary phone. The client must sign the exact UTF-8 request-body SHA-256 using the existing device-proof protocol and send that proof in `X-IAO-Device-Proof`, with the same bearer session used for operator-session binding. The signed request body is:

```json
{
  "conversation_id": "<owned-conversation-uuid>",
  "message": "Your request",
  "execution_mode": "queued"
}
```

Send it to `POST /v1/chat` with an `Idempotency-Key`. A successful submission returns HTTP 202 and a task ID; poll `GET /v1/tasks/{task_id}` until it reaches a terminal state. The worker rechecks the exact session digest and device ID immediately before model execution, uses the same configured provider router as the API, persists the user/assistant messages, records model identity and output digests, and completes the task through the lease-fenced queue. Guest sessions and unsigned or unbound devices are rejected. Model output remains advisory and cannot grant tool permissions.

The Gemini provider config and `GEMINI_API_KEY` must be available to the **worker** for queued generation. Keep them available to the API as well if synchronous visitor chat is enabled. Mount the provider file read-only into each process that uses the router. A successful mocked test proves routing and audit behavior; only a live provider response proves the external Gemini credential and network path.

The public web client now selects the signed queued path automatically when `/v1/operator/session/status` reports `IDENTITY_BOUND_READ_ONLY`: it signs the exact `/v1/chat` request with the enrolled phone key, supplies an idempotency key, polls the durable task endpoint, and displays the worker's result. Visitor or unassociated sessions retain the ordinary synchronous chat path and never gain queue authority. The operator must complete both session association and primary-device binding in the identity panel before the queued path is accepted.

