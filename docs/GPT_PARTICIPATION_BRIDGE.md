# IAOGPT GPT Participation Bridge

## Purpose

This bridge lets an independently operated GPT participate as a reasoning node
through its own GPT Action. IAOGPT queues bounded work; the participant pulls
the task, reasons inside its own GPT session, and submits its answer. IAOGPT
coordinates and evaluates the returned contribution. The participant is not
turned into an IAOGPT-owned model server or treated as a provider API.

## Lifecycle

1. An already authenticated IAOGPT operator provisions a node with a name and
   explicit capability grant. The bridge returns a high-entropy bearer
   credential exactly once; store it as the GPT Action's API key.
2. The GPT Action calls \`POST /v1/gpt-node/tasks/claim\`. It receives one task
   and its bounded lease, or an idle response.
3. The GPT reasons on the task in its own session and calls
   \`POST /v1/gpt-node/tasks/{task_id}/result\`.
4. IAOGPT stores the answer and SHA-256 evidence digest, then can correlate it
   with other independent node responses.
5. The operator may revoke the node. Revocation blocks future claims/results
   and cancels pending leases.

## Trust and limits

- Provisioning is explicit operator-authorized opt-in; discovery is not trust.
- Credentials are stored only as SHA-256 hashes. The plaintext is returned once.
- Each node is restricted to its granted capability set and its own tasks.
- Tasks have a 180-second lease; expired claims can be recovered.
- Answers are bounded to 20,000 characters. Prompts are bounded to 8,000.
- The bridge authenticates the enrolled GPT Action credential, **not the
  underlying GPT model identity**. It cannot cryptographically prove that a
  specific ChatGPT model authored the answer.
- GPT Actions are pull-driven. The backend cannot wake arbitrary custom GPTs,
  invoke them in the background, or promise continuous availability. A node
  participates when its GPT Action is invoked by its operator/session.
- This bridge does not grant shell, code execution, privileged device control,
  or arbitrary tools to remote participants.

## Operator routes

- \`POST /v1/gpt-nodes\`: provision node; operator bearer session required.
- \`GET /v1/gpt-nodes\`: inventory; operator bearer session required.
- \`POST /v1/gpt-nodes/{node_id}/tasks\`: dispatch a bounded prompt to a
  granted capability; operator bearer session required.
- \`DELETE /v1/gpt-nodes/{node_id}\`: revoke; operator bearer session required.

## GPT Action routes

- \`POST /v1/gpt-node/tasks/claim\`
- \`POST /v1/gpt-node/tasks/{task_id}/result\`
- \`GET /v1/gpt-node/status\`

Configure the OpenAPI Action schema in
\`openapi/iaogpt-gpt-node-actions.yaml\`. Replace its server placeholder only
when the real HTTPS API origin has been deployed and verified. Do not point an
Action at GitHub Pages: Pages serves the static UI, not this API.
