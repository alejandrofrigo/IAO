# Iroh transport for IAOGPT federation

## Purpose

Iroh is an additional native transport for the existing universal peer adapter
registry. It does **not** remove the need for remote participants: a remote
endpoint must run the IAOGPT federation ALPN and return the signed IAOGPT hello
and capability manifest. Arbitrary public Iroh endpoints are not automatically
IAOGPT members.

The adapter separates two identities:

- Iroh EndpointId: the transport identity bound to the QUIC connection and
  endpoint ticket.
- IAOGPT Ed25519 identity: the signed application identity carried in the
  federation hello and manifest.

A successful transport hello and capability negotiation do not grant
membership. The Iroh data path also implements the existing signed bilateral
BASIC admission and signed application-message receipt flow. It runs only when
local consent or the existing explicit BASIC auto-admission policy is enabled.
The default Iroh offer grants only `federation.message`; compute, storage,
relay, and other capabilities remain separate scoped grants.

## Supported path

- Native Python runtimes on platforms for which the official Iroh Python wheel
  is published.
- Direct QUIC connections when the remote endpoint is reachable.
- Optional explicitly configured multi-relay fallback.
- Persistent Iroh endpoint identity stored outside the repository.
- Existing IAOGPT signed hello, challenge, and capability-manifest format.
- Bilateral BASIC consent offers/acceptances and signed application messages.
- Existing local sovereign admission ledger, keyed by the canonical IAOGPT
  Ed25519-derived node_id so multiple Iroh EndpointIds for the same Ed25519
  identity do not create duplicate Iroh admissions. The Iroh EndpointId is
  separately bound to the authenticated QUIC connection by the signed hello.
  The existing libp2p admission path still uses libp2p PeerIDs; cross-transport
  ledger aliasing/count unification remains a separate migration.
- The existing federation registry, with transport id `iroh`.

The official Python binding exposes Iroh endpoints and QUIC streams. The
higher-level `iroh-docs`, `iroh-blobs`, and `iroh-gossip` protocols, and a
configurable Mainline-DHT address-lookup path, are not part of the FFI surface
used here. Therefore this adapter currently advertises Iroh tickets through
IAOGPT's existing signed DHT/GossipSub discovery path. A fully libp2p-free
discovery plane would require a native Rust Iroh integration. The adapter does
not claim Iroh CRDT document replication or durable blob replication; IAOGPT's
existing signed replication path remains responsible for those functions.

## Configuration

Install the optional interoperability dependencies:

```sh
python -m pip install -e ".[dev,interop]"
```

Set a unique identity path for each independent runtime. The file is generated
with mode 0600 where supported and must be backed up securely:

```sh
IAO_IROH_IDENTITY_PATH=/path/to/this-runtime/iroh-endpoint.key
```

The persistent federation daemon keeps its inbound Iroh listener disabled
unless the operator explicitly sets:

```sh
IAO_IROH_LISTENER_ENABLED=true
```

When enabled, the daemon publishes its EndpointId and ticket in its local
runtime report and includes the ticket in its signed peer record for DHT and
GossipSub discovery. The report distinguishes record creation from successful
network publication; neither action grants membership.

No managed relay is enabled by default. With no relay URLs, the endpoint uses
direct connectivity only. To permit independently operated relays, set a JSON
array of HTTPS relay URLs:

```sh
IAO_IROH_RELAY_URLS_JSON='["https://relay-a.example/","https://relay-b.example/"]'
```

Use relays operated by different parties and regions; do not place a single
relay operator in the trust root. Relays carry encrypted traffic but can still
observe connection metadata. Relay reachability is not proof of peer identity
or federation membership.

## Endpoint exchange

The persistent runtime adds the Iroh ticket to its existing Ed25519-signed
peer record and publishes that record through the existing DHT/GossipSub
discovery path. The record's `peer_id` remains the IAOGPT Ed25519-derived
node_id; the ticket separately binds the Iroh EndpointId. When local consent
or BASIC auto-admission is enabled, the runtime can perform signed bilateral
BASIC admission and send a signed `federation.message` heartbeat over Iroh.
The transport adapter does not infer consent from discovery. A peer descriptor
is:

```json
{
  "peer_id": "<remote IAOGPT Ed25519-derived node_id>",
  "endpoints": [
    {
      "transport": "iroh",
      "address": "<remote EndpointTicket>"
    }
  ]
}
```

Register the adapter with the same IAOGPT Ed25519 key and capability registry
used by the federation:

```python
from omega.iroh_peer_transport import (
    IrohPeerListener,
    register_iroh_peer_transport,
)
```

The inbound listener must be explicitly enabled by the operator. It uses the
runtime's sovereign admission ledger and local consent policy. Transport
handshake alone does not set the BASIC membership flag; only bilateral signed
offers and acceptances do. The default Iroh data-plane path grants only the
BASIC `federation.message` capability.

## Browser and mobile compatibility

This change does not replace the current browser libp2p/WebRTC path. The Python
Iroh adapter is for native/server runtimes; browser deployment needs a separate
JavaScript/WebAssembly adapter and cross-runtime E2E proof. Keep browser nodes
on the existing browser transport until that adapter is validated.

The official Iroh language matrix includes Python on common desktop/server
platforms and Kotlin/JavaScript bindings for Android; the Python binding itself
is not listed as supported on Android. Mobile integration must use the
platform-supported binding rather than assuming a Python wheel exists.

## Evidence gates

Before counting an Iroh endpoint as an IAOGPT member, require all existing
federation gates: distinct independent EndpointIds and IAOGPT Ed25519
identities, mutual authenticated connections, signed bilateral BASIC consent,
signed application messages, durable membership replication, durable data
replication, and recovery after a peer disconnect. The current Iroh adapter
does not yet implement Iroh Docs/Blobs CRDT replication; durable replica state
continues to use the existing replication path. A local loopback test is
transport qualification only and does not establish global deployment or
permanent availability.
