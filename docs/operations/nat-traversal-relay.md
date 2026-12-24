# IAOGPT NAT traversal and relay operation

The persistent peer integrates the py-libp2p 0.8.3 AutoNAT, Circuit Relay v2
and DCUtR services on the same long-lived host as the IAOGPT identity and
federation protocols.

## Connectivity behavior

- AutoNAT asks four independently connected peers to dial the node's observed
  addresses. Until enough independent verdicts exist, reachability is
  `UNKNOWN`; a local port bind is never reported as public reachability.
- Every node enables Circuit Relay v2 client and STOP roles so it can reserve
  a route and accept a relayed inbound connection.
- DCUtR attempts to upgrade a relayed connection to a direct connection when
  both peers and their NATs support it.
- Relay HOP (forwarding other peers' traffic) is disabled by default. An
  operator may separately opt in with `IAO_LIBP2P_RELAY_HOP_OPT_IN=true`.
  HOP is bounded to 1 hour, 64 MiB per circuit, 8 concurrent circuits and
  4 reservations. Operators remain in control of their bandwidth and uptime.

Relay discovery and reservation are best-effort and replaceable. No relay is
a membership authority or a required central service. A peer can remain
reachable outbound-only if it cannot reserve a relay.

## Trust boundary

NAT traversal changes the path packets take; it does not change application
trust. A relay, bootstrap node or connected peer cannot admit another peer,
sign on its behalf, grant capabilities, or execute remote code. IAOGPT still
requires its bilateral Ed25519 admission handshake and separately scoped
capability consent.

## Evidence fields

Each persistent cycle reports AutoNAT verdict, number of independent servers
queried, relay candidates, active reservations, and whether local HOP service
is enabled. `UNKNOWN` is an honest result when fewer than four independent
dial-back peers are available. CI tests and ephemeral runners do not prove
that a public relay reservation or a permanent Internet path exists.
