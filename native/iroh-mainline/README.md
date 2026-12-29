# Native Iroh Mainline sidecar

This crate is an isolated Rust 1.91 process. It must not be added to
`mobile/rust/edge-core`, whose Rust 1.83 MSRV is shared by mobile builds.

## Current scope

- Creates one persistent Iroh EndpointId using a 32-byte key under
  `IAO_IROH_MAINLINE_STATE_DIR/endpoint.key` (0600 on Unix).
- Starts an Iroh QUIC endpoint with the IAOGPT sidecar ALPN.
- Uses Mainline DHT and `iroh-mainline-endpoint-discovery` 0.2.0.
- Discovers address-index servers through an untrusted rendezvous hash. It
  does not call `n0_defaults()`, load the N0 curated list, or enable N0 relay
  or DNS address lookup.
- Publishes a namespace announcement while the process is alive and exposes
  newline-delimited JSON IPC on stdin/stdout.
- Resolves endpoint IDs for a namespace and returns them as
  `candidates_only`.

## IPC

The first output line is a startup record with `endpoint_id` and the direct
`endpoint_addr` string. Send requests such as:

```json
{"op":"resolve","namespace":"iaogpt/federation/bootstrap/v1","limit":32}
```

The response explicitly carries `membership_granted:false` and an empty
`capabilities_granted` list. The sidecar does not treat Mainline candidates
or an authenticated Iroh transport handshake as IAOGPT membership.

## Explicit limitations

- This milestone is a Mainline discovery/endpoint sidecar, not a finished
  federation member adapter. It does not yet bind the Iroh EndpointId to the
  IAOGPT Ed25519 identity with the signed IAOGPT hello/BASIC consent flow.
- It does not yet implement Iroh Gossip, Blobs, Docs, durable replica
  manifests, replication receipts, or peer-loss recovery.
- Relay mode is disabled. This build advertises direct endpoint addresses;
  cross-NAT operation requires a separately operated relay and a validated
  address exchange path.
- Mainline index discovery through a rendezvous hash is candidate discovery,
  not a trust root. Index responses and endpoint IDs are untrusted until
  application-level authentication.
- The endpoint and Mainline publisher are local runtime state. CI compilation
  is not evidence of public reachability or two independent peers.

These limitations are tracked in issue #452. Do not count this sidecar as an
admitted federation peer until the signed IAOGPT identity, mutual BASIC
consent, durable replication, and independent-machine recovery tests pass.
