# IAOGPT genesis discovery contract

## Status

This document specifies the first trust-boundary primitive for autonomous
network genesis. The Rust edge core can verify a root-signed manifest through
`verify_signed_genesis_manifest`. This is **not yet a public discovery client**:
it does not fetch HTTPS, DNS TXT, or IPFS sources, resolve addresses, dial
peers, publish manifests, or prove Internet reachability.

## Trust model

A node receives the 32-byte Ed25519 genesis root public key through an
out-of-band trusted installation/configuration channel. It must not learn its
trust root from the manifest or from the source that delivered the manifest.
A source is only a replaceable delivery/rendezvous mechanism.

The immutable IAOGPT network identity is derived from this exact protocol
descriptor:

```json
{"crypto":"ed25519","network":"opaque-peer-mesh","protocol":1}
```

The manifest `network_id` must equal the SHA-256 network identifier derived
by the edge core. The signed `protocol` value is currently
`/iaogpt/kad/1.0.0`.

## Manifest shape

The signed JSON object contains exactly these fields:

- `schema`: `iaogpt-network-genesis`
- `version`: integer `1`
- `network_id`: lowercase 64-character hexadecimal network identifier
- `protocol`: `/iaogpt/kad/1.0.0`
- `created_at`, `expires_at`: Unix seconds; validity is bounded to 30 days
- `discovery_sources`: 1–16 unique source URIs
- `root_public_key`: lowercase 64-character hex; must match the pinned key
- `signature`: lowercase hexadecimal Ed25519 signature

The signature is over UTF-8 JSON serialized with sorted object keys and compact
separators, after removing `signature`, prefixed by the byte domain
`IAOGPT-GENESIS-MANIFEST-V1\\0`.

Allowed source URI shapes:

- `https://<DNS-host>/<path>` (no userinfo, query, fragment, IP literal, or
  local hostname)
- `dns+txt://<DNS-name>`
- `ipfs://<CID-like-identifier>`

Source URIs are untrusted transport hints even when included in a valid
manifest. A future resolver must independently validate DNS answers, reject
non-global IP targets, pin the validated dial target, enforce timeouts and
response-size limits, and verify the fetched manifest signature. HTTPS/TLS,
DNS, and IPFS do not become identity authorities.

## Peer lifecycle

Implementations must keep these states distinct:

1. `FOUND`: a candidate address or peer identifier was observed.
2. `AUTHENTICATED`: the peer proved possession of the expected network
   identity and passed a fresh challenge bound to the network ID.
3. `ADMITTED`: local admission policy accepted the authenticated peer and
   persisted its address/capabilities with an audit record.

Discovery alone never grants capabilities, storage, compute, inference, or
remote-code execution. Resource permissions remain separately consented and
revocable.

## Remaining acceptance work

- Add independent HTTPS, DNS TXT, and IPFS manifest fetch adapters.
- Use multiple mirrors and tolerate individual source failures.
- Resolve and pin public IP targets before dialing; keep onion transport on
  its separately verified Tor path.
- Feed only verified genesis addresses into the Rust bootstrap pool.
- Demonstrate a clean node joining from an empty peer cache on an external
  network, then repeat with each source independently unavailable.
- Demonstrate authentication and durable DHT exchange across independent
  nodes and networks.

Until those tests pass, genesis verification is a code capability, not proof
that a public IAOGPT network exists or is operating.
