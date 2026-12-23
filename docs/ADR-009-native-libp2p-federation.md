# ADR-009: Native libp2p federation protocol

## Decision

IAOGPT peers use the native libp2p stream protocol `/iao/federation/1.0.0`
for peer-to-peer identity, consent, capability negotiation, and bounded
reasoning requests. HTTP federation remains a compatibility adapter, not the
transport authority for DHT-discovered peers.

## Security properties

- The libp2p secure connection authenticates the transport Peer ID.
- Each IAO application identity signs a domain-separated canonical document.
  The signed document binds the application key and node ID to the authenticated
  libp2p Peer ID.
- A fresh 256-bit nonce, timestamp, explicit consent, and signed capability
  manifest are required for every stream handshake.
- A peer is only protocol-verified after signature, transport identity,
  challenge, timestamp, and consent checks succeed.
- Capabilities are intersected; discovery never grants trust or permissions.
- Reasoning requests use a narrow message schema, strict size limits, and an
  explicitly supplied local handler. Remote code is never executed.
- Failed verification closes the stream and must leave the peer untrusted.

## Deployment

The optional `p2p` dependency group provides py-libp2p. A node must run a
reachable libp2p listener and register this protocol handler. DHT routing
records alone are not evidence of federation participation. Tor transport
and relay configuration are separate deployment concerns and must be tested
on the deployed host.

## Production acceptance

A real integration test must start two independent hosts, discover/dial one
another, complete this handshake, negotiate a reasoning capability, exchange
a request and response, restart one peer with its persistent identity, and
reject altered signatures, mismatched Peer IDs, replayed challenges, and
unconsented peers. No claim of live federation is made by unit tests alone.
