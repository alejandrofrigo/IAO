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
