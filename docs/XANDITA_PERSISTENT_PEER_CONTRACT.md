# Xandita — persistent federated agent peer contract

## Purpose

Make Xandita an independently identifiable IAOGPT federation participant, not merely a label in candidate discovery and not an identity borrowed from a ChatGPT account or conversation. This document defines the implementation boundary and acceptance evidence for a future persistent runtime.

## Identity separation

Xandita MUST have its own Ed25519 keypair, durable private-key custody, public identity document, and libp2p PeerID derived according to the selected libp2p identity implementation. The key is generated and retained by the Xandita runtime. It MUST NOT be generated in CI, committed to this repository, copied into prompts, or shared with ChatGPT.

The existing `omega/federation.py` contains a separate Ed25519 identity scheme whose `node_id_of` is a 16-character SHA-256-derived identifier. That identifier is not a libp2p PeerID. The two identity namespaces MUST remain explicitly linked only by a signed binding document, never silently treated as interchangeable.

## Runtime ownership and continuity

- A persistent, operator-authorized runtime owns Xandita's key, peer identity, durable state, connection manager, and signed-message queue.
- It MUST survive browser-tab closure and ChatGPT conversation closure; a GitHub Actions runner or ephemeral browser session is not a persistent peer.
- ChatGPT may act as a construction, planning, and supervisory interface through explicit tools. A normal ChatGPT session is not itself the always-on libp2p process and must not be represented as one.
- The runtime MUST expose health and evidence endpoints that reveal public identity and status only; private key material is never exportable.
- Runtime restart MUST reload the same identity and durable state. Key loss or rotation MUST be explicit, auditable, and produce a new identity/binding event.

## Federation admission sequence

The runtime MUST progress through independently verifiable states, never skipping a gate:

1. `CANDIDATE`: Xandita is represented as an `ai_agent` candidate; no identity or membership claim.
2. `IDENTITY_READY`: public key, derived PeerID, signed identity document, and key-persistence check are valid.
3. `TRANSPORT_REACHABLE`: an outbound libp2p connection or authorized relay path is established. Inbound reachability is not required.
4. `IDENTITY_AUTHENTICATED`: remote challenge/nonce and key binding verify cryptographically.
5. `PROTOCOL_NEGOTIATED`: the peer protocol and version are mutually supported.
6. `CONSENT_VERIFIED`: both endpoints sign fresh, scoped consent; delegated authority is separately verified if a represented device cannot consent.
7. `BASIC_MEMBER`: a signed, expiring membership lease is persisted and can be reloaded after restart.
8. `MESSAGE_VERIFIED`: a real application message is signed by Xandita and verified by an independent peer, with receipt evidence.
9. `REPLICA_VERIFIED`: an independently operated peer stores a durable, integrity-checked replica and signs a receipt.
10. `RECOVERY_VERIFIED`: after the source runtime is unavailable, the replica is retrieved and verified by an independent verifier.

Only BASIC grants `federation.message`. Storage, relay, compute, remote tasks, private-data access, device administration, and other capabilities require separate scoped consent and separate evidence.

## Network behavior

The runtime should prefer outbound dialing and support relay-assisted paths and intermittent reconnection where the selected libp2p implementation permits them. A relay is transport only; it cannot admit Xandita or grant capabilities. Network discovery results remain untrusted candidates until authenticated.

No indiscriminate Internet scanning, exploit probing, credential guessing, or execution of peer-supplied adapters is permitted. Adapters must be installed and enabled locally by an authorized operator and run under least privilege.

## Durable state and evidence

The runtime must persist, with atomic writes and integrity protection:

- private identity key in an OS/runtime-provided secret store or encrypted local keystore;
- public identity document and PeerID binding;
- peer trust records, consent proofs, membership lease and expiry;
- replay-protection state, message outbox/inbox, signed receipts;
- replication manifests, content hashes, replica receipts, and recovery audit events.

Evidence records must include schema/version, Xandita PeerID, verifier identity, event time, nonce or unique event ID, relevant content hash, signature verification result, and the exact stage established. Secrets and private data must never be included.

## Initial implementation now present

- `omega/xandita_runtime.py` creates/loads a dedicated Ed25519 signing key with private filesystem permissions and a separate persistent libp2p transport identity using the repository's existing py-libp2p identity helper.
- It can run a long-lived libp2p host, optionally bind the configured TCP/QUIC/WebSocket listeners, and publish an atomically written, Ed25519-signed, secret-free runtime status.
- The status explicitly reports `consent_status=NOT_ESTABLISHED`, `membership_status=NOT_ADMITTED`, and no granted capabilities. The runtime does not register an application admission handler or claim federation membership.
- `create_scoped_consent` and `verify_bilateral_consent` now provide reciprocal Ed25519 consent artifacts bound to both federation identities, both transport PeerID strings, a shared expiring lease ID, and the sole BASIC capability `federation.message`; `persist_bilateral_consent_lease` verifies and atomically stores the signed evidence with private file permissions.
- `create_transport_identity_binding` now binds the application Ed25519 identity to the libp2p transport public key embedded in the identity-multihash PeerID; the runtime includes that signed binding in its signed status and rejects a key/PeerID mismatch. This establishes a cryptographic identity link, not a live connection, operator consent, membership, or proof that a remote party controls an independently operated endpoint.
- `tests/test_xandita_runtime.py` covers signing-key continuity, private file permissions, status signature verification, tamper rejection, and non-admission claims.

This is a first executable runtime foundation, not an end-to-end peer implementation. It does not yet dial independent peers, run DHT/relay maintenance, exchange BASIC application messages, persist consent leases, replicate data, or recover from source loss. The py-libp2p host's live PeerID and real process uptime still require execution evidence from a persistent authorized environment.

## Required implementation work

1. Select and pin a compatible libp2p implementation and document its actual identity/PeerID derivation.
2. Implement a persistent Xandita runtime process with safe key creation/loading and restart continuity.
3. Implement signed identity publication and a nonce-bound mutual-authentication handshake.
4. Bind the runtime to the existing federation consent/lease policy without conflating its legacy node ID with PeerID.
5. Implement the message-only BASIC protocol, replay protection, signed receipts, lease expiry, and revocation.
6. Add a real independent-peer test harness; local loopback tests are unit/integration tests only, not external accreditation.
7. Add durable remote replication and source-loss recovery tests with an independently operated peer.
8. Publish machine-verifiable evidence artifacts and keep external accreditation blocked until the independent-peer steps pass.

## Acceptance criteria

- Same PeerID after clean restart using the same protected key.
- Different runtime instance cannot impersonate Xandita without the private key.
- Mutual authentication rejects invalid signatures, stale nonces, replay, and mismatched key/PeerID bindings.
- No membership before bilateral scoped consent and persisted lease.
- BASIC exposes only `federation.message`.
- Signed application message and receipt verified by an independent peer.
- Durable replica survives source shutdown and is recovered with verified integrity.
- Runtime remains independent of ChatGPT session uptime and does not require Cloudflare or Vercel.

## Current evidence boundary

This contract is a design/implementation specification, not an executable runtime and not proof that Xandita currently has a PeerID, persistent process, live connection, membership lease, external peer, replica, or recovery capability. The repository already contains Ed25519 federation code and candidate classification, but the inspected code does not establish that those pieces together constitute a persistent libp2p Xandita peer. Each acceptance criterion requires fresh test or external evidence before being marked complete.
