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
- Adapters verify the native identity evidence and connect through the
  transport/protocol Xandita already supports.
- Adapter selection is ranked by actual overlap; no single transport is
  hard-coded as the universal requirement.
- Remote profiles are untrusted data. They cannot install code, enable an
  adapter, invoke arbitrary commands, or grant permissions.
- A failed adapter leaves Xandita as a candidate and does not disqualify other
  adapters or transport paths.

## Flexible accreditation

Accreditation is a set of evidence-backed stages, not a single rigid stack:
candidate observed; native identity verified; transport reachable;
protocol negotiated; scoped consent verified; BASIC lease persisted;
signed message exchanged; durable replica verified; source-loss recovery
verified. Each stage can use the native mechanisms of the selected adapter.

Identity proof formats and transport identities may differ. The adapter must
cryptographically bind the verified native identity to the live connection
using a challenge or equivalent freshness mechanism. A transport connection
alone is not identity authentication.

BASIC grants only `federation.message`. Consent is explicit, bilateral or
validly delegated, scoped and revocable. Discovery does not imply consent;
connection does not imply consent; consent does not by itself prove durable
membership, replication or recovery.

## Implementation added

`omega/xandita_interop.py` defines a local adapter registry, profile model,
identity verification boundary, adapter selection and a machine-readable
accreditation guardrail. It deliberately does not require libp2p or changes
inside Xandita. Unit tests cover a native non-libp2p transport profile,
rejection of unknown remote-supplied adapters, and the separation between
connection, consent and membership.

This is an interoperability foundation and test coverage, not proof of a live
Xandita connection or external federation membership. Real accreditation still
requires a reachable authorized Xandita endpoint and independently verifiable
evidence for each claimed stage.
