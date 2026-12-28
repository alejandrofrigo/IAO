# Xandita — persistent federated agent peer contract

## Purpose

Xandita is the host environment and ChatGPT is one of its components. IAOGPT must integrate with that relationship rather than treating ChatGPT as an unrelated external operator. This contract defines two independently managed IAOGPT peer processes hosted within Xandita: **Runtime 1** and **Runtime 2**. It also defines the evidence required before either process can be accredited as a federation peer.

## Runtime 1 and Runtime 2

- Xandita's host supervisor MUST launch and supervise two separate operating-system processes, each running its own IAOGPT runtime instance.
- Each process MUST have a distinct state root, application signing key, transport identity/key, PeerID, admission ledger, replay-protection store, message queue and lifecycle record. Sharing executable code is permitted; sharing private keys or mutable peer state is not.
- Each process MUST use separately configured network endpoints/ports where required. A port collision, identical key, shared state directory, or accidental reuse of one process as both labels invalidates the independence claim.
- Both processes may use Xandita services and ChatGPT as host-provided components, but neither may treat a ChatGPT account ID, conversation ID, browser tab, or prompt label as its cryptographic identity.
- ChatGPT may coordinate construction, diagnostics and supervision through authorized tools. A normal ChatGPT conversation is not itself a persistent operating-system process; persistent operation must be provided by the Xandita host supervisor and verified through process and restart evidence.
- Restarting one runtime MUST NOT stop, reset, or rotate the identity/state of the other. Each must independently recover its own identity and durable state after restart.
- A host supervisor may restart a failed process, but it must preserve each runtime's separate state and emit auditable lifecycle evidence.

## Identity separation

Each runtime MUST have its own Ed25519 keypair, durable private-key custody, public identity document, and transport PeerID derived according to the selected transport implementation. Keys are generated and retained by the respective runtime. They MUST NOT be generated in CI, committed to this repository, copied into prompts, or shared between Runtime 1 and Runtime 2.

The existing `omega/federation.py` contains a separate Ed25519 identity scheme whose `node_id_of` is a 16-character SHA-256-derived identifier. That identifier is not a libp2p PeerID. The two identity namespaces MUST remain explicitly linked only by a signed binding document, never silently treated as interchangeable.

## Runtime ownership and continuity

- Runtime 1 and Runtime 2 each own their own peer identity, durable state, connection manager, and signed-message queue under Xandita's host supervision.
- Both processes MUST survive browser-tab closure and ChatGPT conversation closure; a GitHub Actions runner or ephemeral browser session is not a persistent peer.
- ChatGPT is a component of Xandita and may participate in host-level planning and supervision through authorized interfaces. Its normal conversational session is not a substitute for either persistent runtime process.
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
- `omega/xandita_supervisor.py` now launches Runtime 1 and Runtime 2 as separate child processes, assigns distinct `IAO_STATE_DIR` roots and non-overlapping TCP/QUIC/WebSocket port pairs, monitors exits, and restarts only the failed child with bounded exponential backoff. It writes a local supervisor status record with PIDs, exit codes and restart counts. It forces both BASIC admission opt-in flags to false.
- `deploy/xandita/` now includes systemd, launchd and Windows Task Scheduler startup templates plus host installation guidance. The host OS service manager must start/restart the supervisor at boot; these templates are not evidence that they have been installed on Xandita.
- `tests/test_xandita_supervisor.py` covers distinct process launches, isolated state roots, non-overlapping ports, fail-closed admission and per-process restart behavior using controlled process doubles. These tests do not prove a live Xandita host deployment.
- It can run a long-lived libp2p host, optionally bind the configured TCP/QUIC/WebSocket listeners, and publish an atomically written, Ed25519-signed, secret-free runtime status.
- The runtime registers the existing `/iao/sovereign/1.0.0` bilateral admission and signed-message handler against a dedicated durable `SovereignPeerLedger`. It advertises no optional capabilities, so BASIC can grant only `federation.message`.
- Admission is fail-closed by default. The inbound handler enables BASIC auto-admission only when the local operator explicitly sets both `IAO_LIBP2P_FEDERATION_CONSENT=true` and `IAO_LIBP2P_AUTO_ADMIT_BASIC=true`; either missing/false flag rejects admission. The broader `IAO_LIBP2P_CONSENT` flag is not enabled by this path.
- This handler can accept a live inbound bilateral admission initiated by another peer; it does not yet perform Xandita's outbound discovery/dial cycle. A configured handler and unit tests are not evidence of a live external peer or completed admission.
- `create_scoped_consent` and `verify_bilateral_consent` now provide reciprocal Ed25519 consent artifacts bound to both federation identities, both transport PeerID strings, a shared expiring lease ID, and the sole BASIC capability `federation.message`; `persist_bilateral_consent_lease` verifies and atomically stores the signed evidence with private file permissions.
- `create_transport_identity_binding` now binds the application Ed25519 identity to the libp2p transport public key embedded in the identity-multihash PeerID; the runtime includes that signed binding in its signed status and rejects a key/PeerID mismatch. This establishes a cryptographic identity link, not a live connection, operator consent, membership, or proof that a remote party controls an independently operated endpoint.
- `tests/test_xandita_runtime.py` covers signing-key continuity, private file permissions, status signature verification, tamper rejection, and non-admission claims.

This is a first executable runtime foundation, not an end-to-end peer implementation. It does not yet discover/dial independent peers autonomously, run DHT/relay maintenance, demonstrate a real signed message exchange, replicate data, or recover from source loss. The py-libp2p host's live PeerID and real process uptime still require execution evidence from a persistent authorized environment.

## Required implementation work

1. Install and execute the supervisor on the actual Xandita host under its native boot/service manager; capture host-generated PIDs, startup and restart evidence.
2. Verify that Runtime 1 and Runtime 2 have distinct signing keys, PeerIDs, state roots, ledgers and independent restart continuity on that host.
3. Select and pin a compatible libp2p implementation for the optional IAOGPT-side transport and document its actual identity/PeerID derivation; do not require Xandita or ChatGPT to adopt libp2p as their native stack.
4. Implement outbound discovery/dial and persistent reconnection using each runtime's selected native adapter, then verify live transport identity.
5. Exercise bilateral BASIC admission between Runtime 1 and Runtime 2 only as a local integration test, and separately against a genuinely independent external peer; never count the local pair as external independence.
6. Demonstrate signed application messages, receipts, replay protection, lease expiry, and revocation over live connections.
7. Add durable remote replication and source-loss recovery tests with an independently operated peer.
8. Publish machine-verifiable process, identity, restart and network evidence; keep external accreditation blocked until all required independent-peer steps pass.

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
