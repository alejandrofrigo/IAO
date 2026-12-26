# Independent peer admission and connectivity

## Goal

Move a discovered, authenticated transport peer through a locally verified,
bilateral Ed25519 admission into a persistent federation membership record.
Discovery and connectivity are never membership.

## Decentralized protocol path

1. **Discover** candidate peer records through the Kademlia DHT and signed
   GossipSub observations. Signed records bind the peer identity, addresses,
   expiry and supported transports.
2. **Establish reachability** with native libp2p transports. AutoNAT measures
   dialability; Circuit Relay v2 client reservations provide an alternate
   route; DCUtR attempts direct hole punching. Relay HOP is separately
   opt-in because it consumes the local operator's resources.
3. **Authenticate** the live Noise/libp2p transport PeerID, then bind it to the
   peer's Ed25519 application key and fresh challenge.
4. **Negotiate BASIC membership** with reciprocal, expiring Ed25519-signed
   offers and acceptances scoped to `federation.message`. Each peer stores
   its own local admission ledger. Privileged capabilities and storage remain
   separately consent-gated.
5. **Persist and refresh** the independent peer identity locally, reconnect
   after restart, and renew its bilateral lease. Signed receipts are required
   before reporting admission.
6. **Prove replication separately** with encrypted shard transfer, a durable
   remote receipt and recovery after loss of the origin. A message receipt is
   not a storage receipt.

## No central membership authority

Kademlia and signed peer records are discovery/routing mechanisms. No
rendezvous server, GitHub runner, relay, bootstrap node, HTTPS directory or
operator dashboard can admit a member. A relay may forward packets but cannot
grant identity, membership or capabilities.

## Capacity and continuity

Per-cycle dialing and handshake budgets are local resource controls and use
persistent rotating cursors. They must not become a federation-wide member
limit. The independent-peer registry therefore has no fixed peer-count cap;
its file-size guard is a local defensive storage bound, not a network
membership policy. Existing discovery, gossip, messaging, replication and
scheduled evidence workflows remain independently runnable.

## Independence boundary

No implementation can manufacture another operator's consent or create a
second independently operated runtime from an ephemeral CI runner. A peer is
counted as independent only when separate runtime evidence and its own signed
bilateral acceptance are available. Two PeerIDs alone do not prove two
operators.
