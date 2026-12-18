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
