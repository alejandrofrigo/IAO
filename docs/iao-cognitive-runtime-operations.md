# IAO cognitive runtime operations

This runbook configures the advisory cognitive queue and verifies a real OpenAI
Responses API round trip. It does not grant model output execution authority.

## Runtime configuration

Set these values in the runtime secret manager, or in
`~/.iao-runtime.env` on the Linux runtime host (owner-readable only; mode
`0600`). Never commit the API key or paste it into GitHub issues, logs, or
ChatGPT.

```dotenv
MODEL_ADAPTER=openai
MODEL_PROVIDER=openai
IAO_LLM_ROUTER=0
MODEL_ID=<model-enabled-for-this-api-key>
MODEL_API_KEY=<secret-from-runtime-secret-manager>
MODEL_TIMEOUT_SECONDS=30
MODEL_MAX_OUTPUT_TOKENS=1024
IAO_COGNITIVE_WORKER_ENABLED=1
IAO_COGNITIVE_POLL_SECONDS=2
IAO_COGNITIVE_LEASE_SECONDS=90
```

The server loads the project `.env` and then `~/.iao-runtime.env`; already
exported environment variables take precedence. Set `IAO_LLM_ROUTER=0` so the
runtime selects the direct OpenAI adapter instead of an alternate model router. The OpenAI adapter uses HTTPS
to the fixed `api.openai.com/v1/responses` endpoint, bearer authentication,
bounded timeouts/output, and refuses redirects.

## Verify OpenAI before accepting cognitive work

From the deployed IAO checkout, run:

```sh
python -m scripts.verify_openai_runtime
```

A successful check prints only provider, configured model ID, and
`response_received: true` and `response_verified: true`; it deliberately does not print the response or
credential. A nonzero exit means the provider check failed. Resolve the
reported error code in the runtime logs without exposing the key.

## Cognitive API

Publishing requires an authenticated operator session plus a fresh primary-device
signature in the `X-IAO-Device-Proof` header, bound to the exact POST body and
`/v1/cognitive/tasks` path. This avoids broadening the operator's existing
read-only bearer-token scopes. Reading a result requires an authenticated
operator session and is owner-scoped; guest subjects cannot submit or read. The
routes are:

- `POST /v1/cognitive/tasks` with `{"objective":"...","context":[]}` and the signed `X-IAO-Device-Proof` header
- `GET /v1/cognitive/tasks/{32-character-task-id}`

The mobile browser's `IAODeviceAuthority.submitCognitiveTask()` helper
obtains a one-time device challenge, signs the exact method, route, timestamp,
nonce and SHA-256 body digest, and sends the proof in
`X-IAO-Device-Proof`. Each submission includes an idempotency key inside the
signed request body. The browser keeps that key for a retry of the same
objective; the SQLite queue returns the original task for an identical retry
and rejects reuse of the key with a different body. The device command panel
exposes this as an objective submission control. A successful submission returns HTTP 202 and
`authority: PROPOSAL_ONLY`. Model output is validated and stored as an untrusted proposal. It is not
dispatched to tools, shell commands, code changes, deployment, or policy
updates.

## Worker lifecycle and restart recovery

When a model adapter is configured and
`IAO_COGNITIVE_WORKER_ENABLED` is not false, both supported API entrypoints
start a bounded cognitive worker loop: the stdlib server and the FastAPI
lifespan used by the root production Dockerfile. The existing
`omega.supervisor` supervises the API process; stopping or restarting it
signals the in-process worker to stop. A model request already in flight may
finish during the bounded shutdown window; lease fencing protects later
recovery. The worker
polls the durable SQLite queue, uses a 90-second lease by default, and audits
start, completion, provider failure, and expired-lease recovery.

On restart, an expired `RUNNING` cognitive lease can be claimed by the new
worker. Claiming replaces the lease owner; an older worker's late completion
is rejected by the fencing check. This recovery applies only to advisory
cognitive tasks. The separate executable task queue keeps its fail-closed
interrupted-task behavior.

## Deployment boundary

This repository change wires the runtime, but does not provision a host, a
secret, an OpenAI account/API entitlement, or a production identity issuer.
The current `omega.server.main` deliberately refuses `APP_ENV=production`
until OIDC replaces development token authentication. Therefore a real
production activation still requires the controlled Linux host, OIDC
configuration, the secret above, and a successful live check on that host.


## Production authentication gate

The FastAPI production entrypoint now fails closed when `APP_ENV=production`
because the current API authentication implementation is local HMAC bearer
tokens, not OIDC. A dedicated signing secret does not make that an OIDC
identity provider. The API remains live for container diagnostics, but
`/health/ready` reports blocked/not-ready and protected routes are not
considered production-ready. Do not remove this gate until a real OIDC
issuer/JWKS/audience validator is implemented and connected to operator
identity and device-bound authorization. The stdlib server has the same
production refusal.
