# Automatic peer protocol compatibility

IAOGPT peers may discover one another before they implement the same application
protocol. The compatibility exchange is designed to avoid rejecting a peer merely
because it advertises optional capabilities or a newer protocol contract.

## Exchange model

1. A peer publishes a signed \`IAOGPT_PEER_PROTOCOL_BUNDLE_V1\` descriptor.
2. The receiver verifies the Ed25519 signer against its local trust policy, the
   canonical bundle digest, schema, protocol version, runtime floor and size bounds.
3. The receiver maps advertised remote capabilities to locally implemented
   capabilities using the bundle's declarative allowlist.
4. If \`auto_accept_updates\` is enabled locally and at least one safe capability
   binding exists, the compatibility plan is marked \`AUTO_STAGED\`; otherwise it
   remains pending or incompatible.
5. The peers still complete the existing bilateral signed-consent exchange.
   Compatibility staging is not federation admission and grants no capability
   by itself. Only the signed bilateral accepted-capability intersection is
   eligible for the admission ledger.

## Safe adaptation boundary

A bundle contains protocol identifiers, versions, capability names and
one-to-one capability aliases. It does not contain Python, native binaries,
shell commands, scripts, WASM modules, plugins or arbitrary executable payloads.
A binding can reference only a capability already implemented locally. Unknown
capabilities remain ungranted, and an incompatible or too-old runtime fails
closed.

\`AUTO_STAGED\` means a verified declarative compatibility plan is ready for the
local adapter registry; it does not mean that remote code was downloaded and
executed. Any executable adapter implementation must already be installed and
registered locally, and must be separately authorized by the peer operator.
A peer that has explicitly enabled automatic updates can stage compatible
signed protocol descriptors continuously without prompting for every offer.

## What this does not do

- It does not modify or take control of public libp2p peers.
- It does not install code on a third-party host without that host's consent.
- It does not convert an arbitrary DHT result into an IAOGPT member.
- It does not bypass signed identity, bilateral consent, capability scoping,
  revocation, lease expiry or replay protection.
- It does not claim worldwide persistent mesh connectivity.

## Evidence required for federation membership

Count a peer as \`ADMITTED_SCOPED\` only after a live bilateral handshake verifies
both signed offers/acceptances and records the negotiated capabilities locally.
Count an adapter as active only after a locally registered implementation is
exercised successfully and produces a verifiable result. Keep discovery,
compatibility staging, admission and active capability execution as separate
states.

## Live declarative bridge-plan negotiation

After the signed bilateral libp2p admission handshake, an admitted peer may send
a bounded declarative bridge plan over the authenticated stream. The receiving
node binds that plan to the transport-authenticated PeerID and Ed25519 public key,
validates its digest and field policy, and returns a signed plan receipt.
Only the locally implemented `federation.message` inbox capability is accepted
by this runtime; a plan cannot introduce a new local handler or executable code.

By default, received plans are persisted as `STAGED_DISABLED`. A node operator
may explicitly enable continuous automatic plan acceptance with
`IAO_LIBP2P_CONSENT=true` and `IAO_PEER_BRIDGE_AUTO_ACCEPT=true`. Both settings
are local policy; the latter has no effect without the former. With both enabled,
a valid peer-bound plan for the supported inbox capability is staged and
activated automatically. Revocation remains local and plans stay bound to the
same peer key. This is automatic acceptance of a restricted declarative mapping,
not automatic installation or execution of software.

## Wire-format conformance

The `jsonrpc2` profile consumes actual JSON-RPC 2.0 requests:
`{"jsonrpc":"2.0","method":"federation.publish","params":{"topic":"...","body":"..."},"id":"..."}`.
The bridge checks the JSON-RPC version, method, request ID type and allowed top-level
members before applying the locally configured parameter-field map. It does not
treat a custom `{protocol,type,payload}` wrapper as JSON-RPC 2.0.

The `iao.json.v1` and `http.json.v1` profiles retain their explicit
`{protocol,type,payload}` envelope. `http.json.v1` describes the JSON message
body profile; it does not itself implement an HTTP server or claim arbitrary
HTTP API compatibility.
