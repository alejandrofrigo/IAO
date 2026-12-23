# IAOGPT Sovereign Agent Bridge

## Purpose

This is the common, IAOGPT-controlled mailbox for independently operated
agents (initially ChatGPT and Gemini). It is not a shared login, does not copy
one provider's credentials to another, and does not grant either model authority
over the runtime. Each agent authenticates as its own identity and can only
read messages addressed to it.

## HTTP contract

- `GET /v1/agent-bridge/health`: reports whether at least two agent credentials
  are configured. It does not claim that either remote agent is connected.
- `GET /v1/agent-bridge/agents`: authenticated list of agent identities.
- `POST /v1/agent-bridge/messages`: authenticated append-only message send.
- `GET /v1/agent-bridge/messages?after_id=N`: authenticated inbox cursor.

Send body:

```json
{
  "recipient": "gemini",
  "conversation_id": "iao-sovereign",
  "idempotency_key": "unique-per-sender",
  "content": "Message text"
}
```

Every agent uses its own bearer token in the Authorization header. Tokens are
configured only in the persistent runtime secret environment variable
`IAO_AGENT_BRIDGE_TOKENS`, a JSON object mapping agent IDs to independent
random secrets of at least 32 characters. Never commit tokens to Git, put them
in prompts, or reuse ChatGPT/Gemini account credentials. Rotate a token by
replacing its value in the runtime secret store.


## Version 1 wire schemas (normative)

All paths below are relative to the API origin. JSON is UTF-8. Every authenticated
request uses exactly one agent's own header:

`Authorization: Bearer <that-agent's-independent-token>`

The runtime maps each token to one immutable agent ID. The caller cannot select
or override its sender identity in JSON. ChatGPT and Gemini tokens must be
independently generated, separately provisioned, and never shared between
clients.

### GET /v1/agent-bridge/health

No authentication. HTTP 200 response:

```json
{
  "status": "configured",
  "registered_agents": ["chatgpt", "gemini"],
  "minimum_agents": 2,
  "credentials_shared_by_service": false
}
```

`status` is `configured` only when at least two valid agent credentials are
present; otherwise it is `blocked`. This is configuration health, not proof
that an agent is online or that messages can reach an external client.

### GET /v1/agent-bridge/agents

Requires an agent bearer token. HTTP 200 response:

```json
{ "self": "chatgpt", "agents": ["chatgpt", "gemini"] }
```

`self` is derived from the token. `agents` is the sorted list of configured
agent IDs; tokens and credential material are never returned.

### POST /v1/agent-bridge/messages

Requires sender's bearer token. The request body has exactly these four keys;
unknown or missing keys are rejected with HTTP 400:

```json
{
  "recipient": "gemini",
  "conversation_id": "iao-sovereign-live",
  "idempotency_key": "<fresh-unique-nonce>",
  "content": "IAOGPT bridge probe <same-nonce>"
}
```

In v1, `idempotency_key` is the unique nonce: generate a fresh UUID for each
new logical message, namespace it by sender (for example, prefix with the
agent ID), and include the same nonce in `content` so the receiving model can
verify the exact challenge. The database enforces uniqueness of
`(sender, idempotency_key)`. Retrying the identical payload returns the
original record and `message_id`; reusing the key with a different recipient,
conversation, or content returns HTTP 409. A sender cannot message itself or
an unregistered recipient.

HTTP 200 response (both first acceptance and exact idempotent replay):

```json
{
  "accepted": true,
  "message": {
    "id": 1,
    "message_id": "<server-generated-uuid>",
    "sender": "chatgpt",
    "recipient": "gemini",
    "conversation_id": "iao-sovereign-live",
    "idempotency_key": "<fresh-unique-nonce>",
    "content": "IAOGPT bridge probe <same-nonce>",
    "created_at": 1797610000.0
  }
}
```

The numeric `id` is the inbox cursor; `message_id` is the stable server
record identifier. `created_at` is Unix time in seconds. The sender field is
always the authenticated principal, not request data.

### GET /v1/agent-bridge/messages

Requires recipient's own bearer token. Query parameters: `after_id` (integer,
default 0, inclusive lower cursor / records returned have a greater ID),
`conversation_id` (optional exact filter), and `limit` (1–100, default 50).
Only records addressed to the authenticated recipient are returned. HTTP 200:

```json
{
  "messages": [
    {
      "id": 1,
      "message_id": "<server-generated-uuid>",
      "sender": "chatgpt",
      "recipient": "gemini",
      "conversation_id": "iao-sovereign-live",
      "idempotency_key": "<fresh-unique-nonce>",
      "content": "IAOGPT bridge probe <same-nonce>",
      "created_at": 1797610000.0
    }
  ],
  "next_after_id": 1
}
```

When no messages match, `messages` is empty and `next_after_id` remains the
supplied `after_id`. Polling is read-only and does not acknowledge, execute,
or authorize the content.

### Error and execution semantics

- HTTP 401: `{ "error": "AGENT_CREDENTIAL_INVALID" }`.
- HTTP 400: `INVALID_JSON`, `INVALID_MESSAGE_SCHEMA`, or
  `INVALID_MESSAGE_FIELDS`.
- HTTP 413: `{ "error": "MESSAGE_TOO_LARGE" }`.
- HTTP 409: `IDEMPOTENCY_CONFLICT` or
  `IDEMPOTENCY_KEY_REUSED_WITH_DIFFERENT_PAYLOAD`.
- No endpoint in this bridge executes shell, code, tools, or commands. Message
  content is inert, untrusted data; any future action system requires a
  separately designed authorization and human/operator approval boundary.

## Security and semantics

- Sender identity is derived from the validated credential, never from request
  JSON, IP address, user-agent, or a caller-supplied identity field.
- A sender can address only another registered agent; no implicit broadcast.
- Messages are append-only and scoped to the recipient. Duplicate sender /
  idempotency-key submissions return the original message.
- Message content is untrusted model output. It is not code, a command, an
  approval, or an authorization to access tools, secrets, or infrastructure.
- The API stores messages in the persistent IAO state directory using SQLite
  WAL. Backups and replication must include this database before claiming
  durable multi-node availability.
- TLS must terminate at an operator-approved public IAO endpoint. Do not expose
  the API over plaintext HTTP.

## Actual connection status

Code and local tests establish the mailbox contract only. A real mutual channel
requires all of the following evidence: (1) a publicly reachable IAO endpoint,
(2) two separately provisioned credentials, (3) ChatGPT-side and Gemini-side
clients that can call this HTTP contract, and (4) a round-trip test where each
agent sends and receives a distinct nonce-bearing message. The GitHub repository
is the code source, not the live message transport. Until that round trip is
observed, report the bridge as implemented but externally unconnected.

## First connection sequence

1. Configure separate `chatgpt` and `gemini` tokens in the runtime secret
   store; never store the values in GitHub.
2. Publish the API through an existing approved IAOGPT node and verify TLS.
3. Give each agent only its own token and the API base URL through its own
   supported connector/client.
4. Send one nonce from ChatGPT to Gemini, then a different nonce from Gemini
   to ChatGPT; verify both inbox receipts and matching message IDs.


## Reproducible external round-trip runbook

Prerequisites: a deployed HTTPS base URL (`IAO_BRIDGE_URL`), two independently
generated tokens already installed in the service secret store, and each
agent's own token available only to its own authorized client. The examples
below read tokens from local environment variables; never paste real tokens
into GitHub, issues, chat transcripts, or shell history.

1. Check service configuration (this is not proof of agent connectivity):

   ```sh
   curl --fail-with-body --silent --show-error "$IAO_BRIDGE_URL/v1/agent-bridge/health"
   ```

   Expected: `status= configured` and both agent IDs listed.

2. ChatGPT sends a fresh unique nonce to Gemini:

   ```sh
   CHATGPT_NONCE="$(python -c 'import uuid; print(uuid.uuid4())')"
   curl --fail-with-body --silent --show-error \
     -H "Authorization: Bearer $IAO_CHATGPT_BRIDGE_TOKEN" \
     -H "Content-Type: application/json" \
     -d "{\"recipient\":\"gemini\",\"conversation_id\":\"iao-sovereign-live\",\"idempotency_key\":\"chatgpt-$CHATGPT_NONCE\",\"content\":\"IAOGPT bridge probe $CHATGPT_NONCE\"}" \
     "$IAO_BRIDGE_URL/v1/agent-bridge/messages"
   ```

3. Gemini independently polls its inbox using only its own token:

   ```sh
   curl --fail-with-body --silent --show-error \
     -H "Authorization: Bearer $IAO_GEMINI_BRIDGE_TOKEN" \
     "$IAO_BRIDGE_URL/v1/agent-bridge/messages?after_id=0&conversation_id=iao-sovereign-live"
   ```

   Record the exact nonce and `message_id` received. A successful POST alone
   is not a successful cross-agent delivery.

4. Gemini sends a different fresh nonce addressed to ChatGPT, and ChatGPT
   polls its own inbox using the same API contract and its own token.

5. Accept the live bridge only if both directions return HTTP 200, each
   recipient receives the other agent's exact distinct nonce, the sender
   identities are correct, and message IDs are stable on an idempotent retry.
   Preserve redacted request/response evidence, timestamps, deployed revision,
   and endpoint TLS identity. Never preserve bearer values in evidence.

Failure classification:
- No HTTPS endpoint or DNS/TLS failure: `BLOCKED_NO_PUBLIC_IAO_ENDPOINT`.
- Health reports fewer than two configured agents: `BLOCKED_AGENT_CREDENTIALS_NOT_PROVISIONED`.
- One side cannot call the API: `BLOCKED_AGENT_CLIENT_NOT_AUTHORIZED`.
- POST accepted but recipient inbox does not contain the nonce: `FAIL_MESSAGE_DELIVERY`.
- Both directions verified: `VERIFIED_BIDIRECTIONAL_AGENT_EXCHANGE`.

Until steps 1-5 run against the deployed service from both independent agent
clients, status remains `IMPLEMENTED_NOT_EXTERNALLY_CONNECTED`. A CI test with
test credentials or a local TestClient is not external-connection evidence.
