# Open P2P capability contract

The persistent libp2p daemon is the runtime authority for its own observations.
This contract exposes a fail-closed, per-cycle capability matrix in its local
federation report. It deliberately separates:

- DHT candidates from authenticated application peers.
- Authenticated peers from bilateral consent/admission.
- Admission from verified signed application-message receipts.
- Replication configuration from healthy remote replication.
- Recovery attempts from independently attested source-loss recovery.
- All local observations from proof of a worldwide decentralized mesh.

The contract does not create peers, grant third-party resources, or change the
daemon's lifecycle. It does not alter GitHub Actions schedules, triggers,
concurrency groups, or cancellation policy.

## Sovereignty invariants

- No central authority, hosted coordinator, or Cloudflare service is required.
- Each node owns its identity, state, trust decisions, and local ledger.
- Third-party compute, storage, bandwidth, or installation requires explicit,
  signed, scoped, revocable consent from that resource's operator.
- Discovery is open and provisional; it is never authorization.
- Bootstrap addresses are replaceable entry hints, not authorities.
- A node with no reachable peer hint and no local discovery source cannot
  mathematically discover an otherwise unknown network from zero information.

## Evidence required for the full milestone

A worldwide-mesh claim remains blocked until independent operators demonstrate
publicly reachable compatible peers, authenticated bilateral admission,
signed application exchange, encrypted remote storage, durable state after
peer restart, and source-loss recovery from a surviving peer. Evidence must
bind operator-controlled identities, the exact software revision, storage
receipts, restart, source-loss, and recovered plaintext digest.

A GitHub Actions success, a DHT candidate count, a transport connection, or
an ephemeral runner is not proof of those properties. The contract therefore
keeps `worldwide_autonomy_proven=false` rather than inferring it from partial
signals.
