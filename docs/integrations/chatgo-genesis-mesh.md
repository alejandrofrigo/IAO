# ChatGo ↔ IAOGPT Genesis Mesh

## Integration boundary

The public project `tk103331/ChatGo` is an AI client and agent host. Its
documented integration surface is Agent2Agent (A2A), MCP and AG-UI. Its A2A
agent card is served at `/.well-known/agent-card.json`; HTTP+JSON requests are
accepted at `/a2a/message:send`. The ChatGo Web listener always requires a
bearer token. By default the desktop listener binds to loopback, so it is not
reachable from Genesis Solo on a separate Android device.

ChatGo is therefore an **application-level agent**, not a libp2p peer. Its
A2A endpoint must not be counted as a Genesis transport connection or as a
replica/storage provider.

## IAOGPT connector

`omega/chatgo_a2a.py` provides a text-only A2A client. It:
- fetches and validates the ChatGo agent card;
- authenticates with the configured bearer token;
- sends text messages to `/a2a/message:send`;
- rejects remote plaintext HTTP and all redirects;
- caps prompts and response sizes;
- does not call ChatGo MCP tools, ACP agents, terminal or computer-use APIs.

The router automatically enrolls a same-user desktop ChatGo when
`~/.chatgo/config.yaml` has `web_enabled: true` and a saved, non-empty
`web_token`; it uses the documented loopback listener at `127.0.0.1:8422`.
It never changes ChatGo settings or reads its runtime logs. If ChatGo is on a
different machine, configure these variables only on an IAOGPT runtime that
is allowed to reach the ChatGo host:

- `IAOGPT_CHATGO_A2A_URL`: HTTPS base URL of the ChatGo Web listener.
- `IAOGPT_CHATGO_A2A_TOKEN`: ChatGo Web bearer token.

The connector is available through `client_from_environment()`. A missing
endpoint means ChatGo is not enrolled; it is not treated as an offline peer.

## What is still required for automatic federation discovery

ChatGo's documented desktop Web listener binds to loopback by default, and
the ChatGo repository does not currently document a Genesis Mesh/libp2p or
Nostr signed-service-announcement publisher. An IAOGPT instance cannot
discover a ChatGo process on another device from the GitHub source repository
alone. Automatic enrollment requires a ChatGo-side extension that publishes
a short-lived, signed A2A service descriptor (endpoint, agent-card hash,
expiry, network identifier and revocation key) over a replaceable discovery
transport. IAOGPT must then verify that descriptor, fetch the card, authenticate
the bearer token, and keep A2A availability separate from P2P membership.

No ChatGo service endpoint or token was present in this integration task.
Consequently this commit prepares the secure client and contract, but does not
claim that a live ChatGo instance has joined the federation.

## Device autonomy and permission boundary

Genesis Solo starts its P2P service after the owner's initial signed
network-only consent and resumes after reboot or package replacement while
that consent remains valid. The owner-authorized network-only lease is renewed
locally using the same device key, on a bounded seven-day cycle; renewal adds no
new permission and stops when the owner revokes participation or the signed
lease can no longer be validated. Android policy can still stop or defer
background execution. The mobile DHT is memory-only; no peer-address cache,
storage offer, compute or inference is enabled by this path. Nostr relays are
replaceable discovery transports, not trusted membership authorities.
