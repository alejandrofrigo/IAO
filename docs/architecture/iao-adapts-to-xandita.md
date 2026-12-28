# IAOGPT adapts to Xandita

## Governing direction

**IAOGPT adapts to Xandita. Xandita is not required to become an IAOGPT-shaped
device or service.** IAOGPT must preserve Xandita's native identity, runtime,
protocols, transport choices and operating constraints wherever a safe,
verifiable adapter can interoperate with them.

The libp2p runtime in the foundational Xandita PR is one possible IAOGPT-side
transport implementation. It is not a prerequisite that Xandita itself run
libp2p, install an IAOGPT runtime, expose inbound ports, or change its native
architecture.

## Adapter boundary

- Xandita advertises a descriptive profile: native identity scheme, available
  transports, supported protocols and optional features.
- IAOGPT selects only adapters already installed and locally enabled by an
  authorized operator.
- Remote profiles are untrusted data. They cannot install code, enable an
  adapter, invoke arbitrary commands, or grant permissions.
- Adapter selection is ranked by actual overlap; no single transport is
  hard-coded as the universal requirement.
- A failed adapter leaves Xandita as a candidate and does not disqualify other
  adapters or transport paths.

## Live-channel identity verification

The adapter flow is deliberately ordered:

1. IAOGPT selects one locally installed adapter and an exact transport/protocol
   match from Xandita's declared native profile.
2. The adapter opens that negotiated connection.
3. Over that same live connection, the adapter performs a fresh native
   challenge/response (or an equivalent protocol-specific proof) and verifies
   the native identity cryptographically.
4. The adapter returns a proof record containing the native identity, verifier,
   proof digest, fresh challenge ID, verification time and connection/channel
   binding.
5. IAOGPT rejects mismatched identity fields, missing proof metadata and
   proofs older than 120 seconds. Failed connections are closed before trying
   another locally installed compatible adapter.

The adapter is local trusted code and owns protocol-specific cryptographic
verification. The registry enforces the result shape, identity equality,
freshness window and same-connection call boundary; it does not independently
re-implement every native signature scheme. A mock adapter in unit tests
validates this contract only and is not cryptographic or external evidence.

## Flexible accreditation

Accreditation is a set of evidence-backed stages, not a single rigid stack:
candidate observed; native identity verified; transport reachable;
protocol negotiated; scoped consent verified; BASIC lease persisted;
signed message exchanged; durable replica verified; source-loss recovery
verified. Each stage can use the native mechanisms of the selected adapter.

Identity proof formats and transport identities may differ. A transport
connection alone is not identity authentication. The live-channel proof
establishes only the native identity/connection stage; it does not imply
consent, federation membership, application-message capability, replication
or recovery.

BASIC grants only `federation.message`. Consent is explicit, bilateral or
validly delegated, scoped and revocable. Discovery does not imply consent;
connection does not imply consent; consent does not by itself prove durable
membership, replication or recovery.

## Implementation added

`omega/xandita_interop.py` defines a local adapter registry, native profile,
exact transport/protocol selection, live-channel identity proof boundary,
freshness checks and failed-connection cleanup. It deliberately does not
require libp2p or changes inside Xandita. Unit tests cover a native non-libp2p
transport profile, rejection of unknown remote-supplied adapters, identity-key
substitution, stale proof rejection and connection cleanup.

A successful local adapter verification can now feed the existing progressive
peer-accreditation evaluator. It advances the assessment only through
`PROTOCOL_NEGOTIATED`; the next required stage is bilateral consent. The
integration returns the live connection to its caller but does not create a
consent artifact, membership lease, or capability grant.

This is an interoperability foundation and test coverage, not proof of a live
Xandita connection or external federation membership. No concrete Xandita
adapter or independent Xandita endpoint has yet been connected. Real
accreditation still requires a reachable authorized endpoint and independently
verifiable evidence for each claimed stage.
