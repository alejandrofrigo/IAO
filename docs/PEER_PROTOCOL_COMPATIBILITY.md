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
