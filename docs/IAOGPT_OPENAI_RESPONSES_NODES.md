# IAOGPT — OpenAI Responses runtime and GPT peer nodes

## Purpose

IAOGPT can use OpenAI models as an intelligence provider without making OpenAI
the mandatory network coordinator or the owner of IAOGPT node identity. Each
IAOGPT host keeps its own Ed25519 node identity, local policy, audit trail,
storage, and peer connections. A configured node may call the OpenAI Responses
API for model inference and then exchange bounded, authenticated task results
with other IAOGPT peers using the existing federation transports.

The Responses adapter is an upstream model adapter, not a P2P transport and
not a hosted copy of an OpenAI model. Two API calls from one process are not
two independent network nodes.

## Provider configuration

Add an entry to the file configured by `IAO_LLM_PROVIDERS_CONFIG`
(default: `~/.config/iao/llm-providers.json`):

```json
{
  "providers": [
    {
      "id": "openai-responses-primary",
      "enabled": true,
      "priority": 10,
      "url": "https://api.openai.com/v1",
      "transport": "openai-responses",
      "model": "gpt-6.2-astra",
      "key_env": "OPENAI_API_KEY",
      "tools": [
        { "type": "web_search" }
      ],
      "max_output_tokens": 2048
    }
  ]
}
```

Set `OPENAI_API_KEY` in the node's secret environment. Never put API keys in
the provider JSON, source control, node announcements, or federation payloads.
The adapter calls the fixed OpenAI Responses endpoint, sets `store: false`,
limits response size and output tokens, and only enables the explicitly
allowlisted `web_search` built-in tool. It does not expose arbitrary remote
MCP servers or execute model-generated code in this initial integration.

Use a model identifier enabled for the account and project that own the API key.
API access, model availability, rate limits, and billing are controlled by the
OpenAI project, not by IAOGPT.

## Configure an IAOGPT node to use GPT locally

For a host whose local IAOGPT inference should be powered by OpenAI Responses,
configure these process environment variables (values shown are examples):

- `MODEL_ADAPTER=openai-responses`
- `MODEL_PROVIDER=openai-responses`
- `MODEL_ID=gpt-6.2-astra`
- `OPENAI_API_KEY` supplied by the host's secret manager/environment
- `IAO_LLM_ROUTER=true`
- `IAO_FEDERATED_GPT_ROUTER=true`

The node can offer its locally configured GPT model to other IAOGPT peers only
after its operator separately opts in:

- `IAO_FEDERATION_PUBLIC_PEERING=true`
- `IAO_FEDERATION_GPT_PUBLIC_CONSENT=true`
- `IAO_FEDERATION_PUBLIC_ORIGIN=https://<public-host>` (or its valid v3 onion origin)
- `IAO_FEDERATION_GPT_MODELS=gpt-6.2-astra`

The public GPT endpoint uses the node's local model adapter, not its federated
router. This prevents recursive peer fan-out. The signed publication binds the
endpoint and model capability to the node's existing Ed25519 identity. A node
must still complete the separate authenticated peer enrollment and advertise a
reachable transport address. Public GPT consent is explicit and can be
withdrawn by disabling the two public-peering flags.

Optional hosted web search can be enabled on that node with
`OPENAI_RESPONSES_WEB_SEARCH=true`. The adapter also exposes the existing
`knowledge.search` tool through Responses function calling when that
read-only tool is registered locally. Arguments are schema-validated, output
is verified against the local corpus, results are size-bounded, and the model
cannot execute arbitrary code or invoke arbitrary tools. Calls and verified
results are recorded in the node's tamper-evident audit chain using digests,
not raw prompts or returned corpus content. Mutating tools and
remote MCP execution remain disabled pending separate authorization and
security review.

## First external GPT nodes

A first node is an independently operated IAOGPT installation configured with
the Responses provider above, its own durable Ed25519 identity, a public
reachable address, and explicit operator consent to offer the selected
federation capabilities.

A second node must run on a separate host or isolated environment, with a
different Ed25519 identity and its own operator-controlled API credentials.
The nodes must discover one another, verify the signed network-bound identity,
complete the nonce-bound admission handshake, and exchange a real task/result.
The receiver must treat remote model output as untrusted data, enforce size and
capability limits, and audit request/result digests without persisting prompts,
replies, or secrets.

A successful model API test proves only upstream inference. A successful local
unit test proves only the adapter contract. External GPT federation is verified
only after independent hosts complete the authenticated exchange and both
sides produce matching audit evidence.

## Operational requirements and limitations

- No API key is bundled in the repository or copied between node operators.
- OpenAI API access is an optional inference backend, not a prerequisite for
  node identity, discovery, peer admission, or local-model operation.
- If every node uses OpenAI for inference, model execution still depends on
  OpenAI availability and account billing. For stronger decentralization,
  configure independent model providers or local models as additional options.
- The initial Responses adapter supports text conversations, optional built-in
  web search, and audited function calling for the existing read-only
  `knowledge.search` tool. Remote MCP routing, file search, code interpreter,
  and mutating tools remain disabled pending separately reviewed adapters,
  operator authorization, and security policy.
- Do not advertise a node as externally reachable until its public address,
  handshake, and bidirectional task exchange have been tested from another
  network.
