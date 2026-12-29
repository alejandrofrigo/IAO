# IAOGPT self-operated Mainline address index

This is a small, standalone Rust 1.91 UDP service for the Iroh Mainline
endpoint-discovery path. It is deliberately separate from the mobile Rust
1.83 edge core.

## Run

Build and run `iaogpt-iroh-mainline-index`. The service binds UDP
`0.0.0.0:60125` by default. Set `IAO_IROH_INDEX_DHT_PORT` to choose another
nonzero UDP port. The host must have a publicly reachable UDP mapping on that
port and must remain online. The service announces itself under the shared
`iroh-addr-index servers v1` Mainline rendezvous infohash.

Bootstrap peers are replaceable through `IAO_IROH_INDEX_BOOTSTRAP`, a
comma-separated list of independent `host:port` DHT nodes. Supplying this
setting replaces the library defaults. Set it to `none` only for isolated
diagnostics: the UDP service can bind, but it cannot announce or be discovered
through Mainline until it learns DHT peers. If unset, the library's ordinary
Mainline bootstrap peers are used; they are connectivity seeds, not identity
or membership authorities.

The service uses the `udp-addr-index` protocol and shares the socket with its
Mainline DHT node. It is not a web server and does not require an HTTP endpoint.

## Federation and trust boundaries

- The index stores short-lived opaque endpoint records in memory.
- Publishers prove return-routability to the observed UDP socket before
  writing. Clients verify the endpoint publisher's signature.
- The index operator cannot forge an endpoint's Ed25519 signature and is not
  an IAOGPT identity authority, consent authority, or membership ledger.
- Mainline announcements identify candidates only. A candidate must still
  complete IAOGPT's signed identity handshake and bilateral BASIC consent.
- This service does not store durable federation membership, application
  messages, blobs, or replicas. It is not a substitute for Iroh Docs/Blobs or
  IAOGPT's signed replication and recovery protocol.
- Storage is in-memory and expires according to the address-index protocol.
  Restarting the service loses its local cache; publishers refresh their
  records and announcements.

## Independent operation

Multiple operators can run independent instances. Each instance announces
under the same public rendezvous namespace; clients can discover candidates
without depending on a single curated server list. Operators should diversify
hosts, networks, and jurisdictions. No operator is a trust root.

This binary is an opt-in service component. CI builds it but does not deploy it,
open a firewall, or prove public reachability. Do not count a host as an
available index server until an external machine has verified its UDP service
and observed its Mainline announcement.

## Native build targets

The workflow builds separate binaries for Linux x86_64, Linux ARM64, macOS
ARM64 and Windows x86_64. These are build artifacts, not hosted deployments;
each operator runs the binary on an independently controlled machine and
configures its own UDP reachability and bootstrap peers. The service remains
a Rust 1.91 sidecar and does not raise the shared mobile edge-core MSRV (1.83).
