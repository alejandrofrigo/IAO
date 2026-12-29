# Native Iroh Mainline sidecar

This crate is an isolated Rust 1.91 process. It must not be added to
`mobile/rust/edge-core`, whose Rust 1.83 MSRV is shared by mobile builds.

## Runtime

- Persists one Iroh endpoint key at `IAO_IROH_MAINLINE_STATE_DIR/endpoint.key`
  (0600 on Unix).
- Uses Iroh QUIC with direct addressing only; relay mode and N0 defaults are
  disabled.
- Uses Mainline DHT plus `iroh-mainline-endpoint-discovery` 0.2.0 to publish
  and resolve endpoint candidates through a rendezvous-hash address index.
- Runs Iroh Gossip, Blobs and Docs protocols on the same endpoint.
- Persists blob data and document metadata beneath the state directory.
- Exposes newline-delimited JSON IPC over stdin/stdout.

## IPC operations

The first output line is a startup record with `endpoint_id` and
`endpoint_addr`. The runtime accepts these requests:

```json
{"op":"resolve","namespace":"iaogpt/federation/bootstrap/v1","limit":32}
{"op":"replica_create"}
{"op":"replica_append","replica_id":"<namespace-id>","key":"membership/snapshot/1","value":"<signed snapshot bytes as UTF-8>"}
{"op":"replica_share_read","replica_id":"<namespace-id>"}
{"op":"replica_import_read","ticket":"<read-only DocTicket>"}
```

- `resolve` returns EndpointIds as `candidates_only`.
- `replica_create` creates a persistent Iroh Docs namespace.
- `replica_append` writes an entry using the node's persistent default Docs
  author. The returned BLAKE3 content hash identifies the committed value.
- `replica_share_read` issues a read-only document ticket containing the
  current direct endpoint addresses.
- `replica_import_read` imports only read-capability tickets and starts Docs
  synchronization with the ticket's peers. Write-capability tickets are
  rejected by this IPC operation.

The runtime deliberately does not expose a write-capability sharing operation:
a Docs write ticket transfers the namespace write secret and must not be
distributed before the IAOGPT identity and bilateral BASIC authorization
protocol is integrated.

Every IPC response explicitly carries `membership_granted:false` and an empty
`capabilities_granted` list. Document replication is not BASIC admission.

## Security and acceptance limits

- Mainline discovery results are untrusted candidates, not members.
- Iroh EndpointId is not yet cryptographically bound to the IAOGPT Ed25519
  identity in this sidecar. Signed IAOGPT hello and bilateral BASIC admission
  remain outstanding.
- Read-only Docs synchronization is implemented, but cross-machine replication
  receipts, durable replica verification, restart/recovery tests between
  independent machines, and multi-writer authorization remain outstanding.
- Direct address tickets may fail behind restrictive NATs. No managed relay,
  N0 relay, or hosted address lookup is silently enabled.
- CI build/test evidence is not evidence of public reachability, two
  independent peers, global deployment, or 24/7 availability.

These remaining acceptance requirements are tracked in issue #452. Do not
count this sidecar as an admitted federation peer until independent-machine
identity, consent, signed-message, replication, and recovery evidence passes.
