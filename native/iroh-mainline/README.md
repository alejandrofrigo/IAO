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
- Publishes a BEP 44 mutable Mainline record containing the endpoint's
  `EndpointAddr`. The record is signed by the same Ed25519 secret key that
  determines the Iroh EndpointId, uses sequence/CAS updates, expires after two
  hours, and is refreshed every 30 minutes.
- Resolves address records by EndpointId and validates the DHT-verified
  signature key, record schema, endpoint-ID binding, address-ID binding, and
  expiry before returning an `EndpointAddr`.
- Runs Iroh Gossip, Blobs and Docs protocols on the same endpoint.
- Persists blob data and document metadata beneath the state directory.
- Exposes newline-delimited JSON IPC over stdin/stdout.

## IPC operations

The first output line is a startup record with `endpoint_id`, `endpoint_addr`,
and `address_record_published`. The runtime accepts these requests:

```json
{"op":"resolve","namespace":"iaogpt/federation/bootstrap/v1","limit":32}
{"op":"resolve_address","endpoint_id":"<iroh-endpoint-id>"}
{"op":"replica_create"}
{"op":"replica_append","replica_id":"<namespace-id>","key":"membership/snapshot/1","value":"<application payload as UTF-8>"}
{"op":"replica_share_read","replica_id":"<namespace-id>"}
{"op":"replica_import_read","ticket":"<read-only DocTicket>"}
```

- `resolve` returns EndpointIds as `candidates_only`.
- `resolve_address` looks up the signed BEP 44 record and returns
  `resolved_address`, `address_record_seq`,
  `address_record_expires_at_unix_ms`, and
  `address_record_verified:true` only after signature and identity-binding
  checks succeed. The returned address is an input for the caller to dial; it
  is not an automatic Iroh address-lookup plugin.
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

## Direct external address configuration

Set `IAO_IROH_EXTERNAL_ADDRS` to a comma-separated list of UDP socket addresses
that are genuinely reachable from other peers and forwarded to this endpoint,
for example `203.0.113.10:9000,[2001:db8::10]:9000`. The example addresses are
placeholders. The sidecar adds these addresses to Iroh before publishing the
signed Mainline record. Do not advertise guessed addresses, private addresses
for Internet peers, or ports that are not forwarded to this endpoint. This is
explicit operator-supplied reachability information, not automatic public-IP
discovery, port forwarding, or NAT traversal.

## Security and acceptance limits

- Mainline discovery results are untrusted candidates, not members.
- Mainline BEP 44 verifies that the address record was signed by the Iroh
  EndpointId key. This binds the published address to that Iroh identity, but
  it does not yet bind that key to the separate IAOGPT Ed25519 application
  identity. Signed IAOGPT hello and bilateral BASIC admission remain
  outstanding.
- Address records contain the endpoint's currently advertised direct
  addresses. A valid signed record is not proof that an address is publicly
  reachable; private addresses, NATs, firewalls, and changing network paths can
  still prevent a connection. There is no managed relay or automatic fallback.
- Read-only Docs synchronization is implemented, but independent-machine
  replication receipts, replica-loss recovery, and multi-writer authorization
  remain outstanding.
- No N0 relay, N0 curated index list, or hosted address lookup is enabled.
- CI build/test evidence is not evidence of public reachability, independent
  machines, global deployment, or 24/7 availability.

These remaining acceptance requirements are tracked in issue #452. Do not
count this sidecar as an admitted federation peer until independent-machine
identity, consent, signed-message, replication, and recovery evidence passes.
