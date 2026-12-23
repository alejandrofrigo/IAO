# IAOGPT universal P2P interoperability layer

## Canonical language

The interoperability core defines `/iaogpt/interop/1.0.0`, a versioned,
machine-neutral envelope with sender/recipient peer binding, capability,
media type, sequence, nonce, timestamp, payload digest and Ed25519 signature.
Canonical JSON is used for deterministic signing; payload adapters support
JSON, UTF-8 text and opaque binary bytes.

## Negotiation and adapters

Peers exchange capability manifests and use only the intersection of locally
registered protocols, transports and media types. New adapters can be
registered for additional formats, application protocols and transports.
Registration is explicit and local; no central registry or provider is
required. A transport or platform is not advertised as supported merely
because its name is known: an adapter must be installed and the remote peer
must negotiate it.

## Security and sovereignty

The envelope verifies sender and recipient identity, signature, timestamp,
nonce shape, digest and a bounded payload size. Existing bilateral consent,
capability admission and peer identity checks remain mandatory. No arbitrary
remote code execution, credential forwarding, platform scraping, or
unauthorized access is introduced. A signed envelope alone does not provide
replay persistence; deployments must bind sequence/nonce to the existing
peer ledger before accepting application side effects.

## Scope

This is a common language and adapter framework, not a claim that every
Internet platform is already reachable. HTTP APIs, WebSocket services, email,
messaging platforms, legacy protocols, and other P2P networks each need
their own protocol-specific adapter, authentication method and remote
authorization. The current default registry advertises only the implemented
libp2p transport and the built-in data formats.
