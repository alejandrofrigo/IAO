# Browser libp2p relay and WebRTC fallback

## Purpose

IAOGPT's browser transport uses libp2p for interoperable peer connections across browser and native runtimes. Nostr is only a discovery/signaling control plane; application payloads, membership events and artifact chunks stay on authenticated P2P data channels or libp2p streams.

## Browser runtime

The browser bundle pins a compatible js-libp2p stack:

- `libp2p@3.6.2`
- `@libp2p/webtransport@6.0.53`
- `@libp2p/websockets@10.1.31`
- `@libp2p/circuit-relay-v2@4.2.22`
- `@libp2p/webrtc@8.0.5`
- `@libp2p/dcutr@3.0.37`
- Noise, Yamux and Identify

The browser node always enables `/p2p-circuit` and conditionally adds `/webrtc` only when `RTCPeerConnection` exists. It registers WebTransport, WebSockets and WebRTC only when each browser API is available, so unsupported transports do not prevent the remaining adapters from starting. After a live Circuit Relay v2 reservation, libp2p must expose a full `/p2p-circuit/webrtc/p2p/<peer-id>` address. IAOGPT advertises and dials that actual address; it does not synthesize a WebRTC route from a generic circuit address. DCUtR is enabled so compatible peers can attempt to upgrade a relayed connection to a direct path when their transports and NATs permit it. The relayed path remains available while its reservation is valid.

## Relay qualification

A relay candidate is promoted only after a live Chromium probe verifies:

1. the remote PeerID equals the PeerID in its multiaddr;
2. the remote supports Circuit Relay v2;
3. the browser obtains its own relay reservation;
4. libp2p exposes the actual browser WebRTC circuit multiaddr;
5. the resulting summary is fresh, timestamped and SHA-256 bound.

A relay reservation alone is not proof of two-peer connectivity. The cross-runner test separately dials the second browser through `/p2p-circuit/webrtc/p2p/<peer-id>`, authenticates both application identities and transfers a signed artifact through the libp2p stream.

## Security and admission

Discovery, relay reachability and transport authentication do not grant federation membership. BASIC admission requires each endpoint's signed consent and bilateral Ed25519 handshake. Relays cannot read or modify the end-to-end encrypted libp2p application stream. Test runners do not establish independent operators, persistent runtimes or durable production replicas; those claims require separate evidence.

## Relay candidates

The public minip2p Circuit Relay v2 endpoint is used as a best-effort probe seed, not as a sole dependency or guaranteed production service. Additional candidates are discovered from public libp2p routing. The browser may attempt static or stale seed addresses only as untrusted dial candidates; it verifies the remote PeerID and obtains a fresh Circuit Relay v2 reservation with an actual WebRTC circuit address before announcing or using a relay. The manifest expires after 24 hours and is refreshed from fresh evidence; no third-party device is enrolled or used as a relay without explicit consent.

## References

- [libp2p WebRTC browser connectivity](https://libp2p.io/docs/webrtc-browser-connectivity)
- [Circuit Relay v2](https://libp2p.io/docs/circuit-relay)
- [DCUtR](https://libp2p.io/docs/dcutr)
- [minip2p public relay reference](https://minip2p.com/docs/reference/public-relay/)
