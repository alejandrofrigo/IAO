# IAOGPT durable federation replication journal

The durable journal is the persistence boundary for encrypted federation events.
It stores opaque `iao-federation-e2e` envelopes, never plaintext task content.

## Implemented

- SQLite WAL with FULL synchronous commits.
- Idempotent event IDs and SHA-256 content-conflict detection.
- Per-peer bounded outbox and backpressure.
- Atomic leases with ownership tokens, expiry, retry scheduling and a dead-letter state.
- A deduplicating inbound receipt ledger and explicit per-peer replication cursors.
- Restart-safe pending work; an expired lease can be reclaimed.
- Inbound recording is explicitly downstream of E2E authentication/decryption.

## Trust and activation boundary

Discovery remains automatic and provisional. A discovered node does not become
an accredited or enrolled participant merely because it appears in a Tor onion
directory, DHT, public feed, or other open network. Accreditation requires a
valid signed publication, proof of possession of the advertised Ed25519 identity,
a fresh challenge, an explicit consent declaration, and local approval of the
capabilities granted to that participant.

The journal is a durable queue, not a network daemon. It does not independently
contact peers, crawl hidden services, publish an onion service, or enroll every
reachable host. A separately configured transport worker must authenticate and
encrypt envelopes, lease work only for an enrolled peer with an active grant,
send over the pinned endpoint, verify the authenticated acknowledgement, and
then acknowledge the lease. The current legacy federation `Node.send/handle`
path has not yet been wired to this journal or to `federation_crypto`;
therefore this commit does not claim live end-to-end encrypted replication.

## Operational limits

- Maximum envelope: 48 KiB; maximum lease batch: 100.
- Maximum pending events per peer defaults to 10,000 and is configurable.
- Retry is exponential and bounded; after 12 attempts an event enters DEAD.
- No remote code execution, private-data access, or implicit trust is granted.
- SQLite files are external persistence artifacts, not IAOGPT's identity or body.


## Automatic open-network federation

IAOGPT does not require a central administrator to approve each open participant.
A node that publishes a signed federation announcement with explicit opt-in
consent, proves possession of its Ed25519 identity in a fresh challenge, and
offers compatible capabilities can be admitted automatically by
`Node.auto_enroll_open_publication()`.

Initial inbound grants are computed locally as the intersection of the peer's
signed capability offers and this node's own `READ_ONLY` capabilities. This
allows immediate low-risk cooperation without granting remote write, shell,
deployment, financial, or other privileged actions. Reachability or discovery
alone never enrolls a participant; opt-in and cryptographic proof are required.
Enrollment is audited as `federation-protocol:auto-opt-in`, not attributed to
a human operator.

This is an automatic admission primitive, not yet a complete autonomous
discovery daemon: discovery adapters, signed publication retrieval, challenge
transport, encrypted replication, LLM request/response orchestration, and
continuous worker scheduling still need end-to-end integration and live
external-peer evidence. No global federation or 24/7 operation is claimed
until those workflows are deployed and verified.


## Live E2E libp2p transport integration

The persistent daemon now registers `/iao/federation/replication/1.0.0`
and invokes its bounded outbox worker inside each existing federation cycle.
The host is configured with the libp2p Noise security transport explicitly;
there is no insecure transport fallback for federation streams. The application
E2E envelope remains an additional recipient-specific security layer.
The worker is enabled only when local `IAO_LIBP2P_CONSENT` is true and the
remote peer has a current bilateral admission containing
`federation.replication`. Discovery candidates and expired/revoked peers are
not eligible.

- Producers call `fetch_peer_encryption_key()` to obtain a fresh, challenge-bound
  X25519 public key signed by the peer's admitted Ed25519 application identity,
  then `enqueue_encrypted_event()` seals the payload with X25519 + HKDF-SHA256
  + ChaCha20-Poly1305 and the sender's Ed25519 signature.
- The worker leases one bounded batch per eligible peer and sends only the
  recipient-bound E2E envelope over a libp2p application stream. The envelope
  binds sender and recipient application identities and a unique event ID.
- The receiver rechecks the live admission and capability, verifies the sender
  signature, decrypts and authenticates the ciphertext, then durably records
  the inbound payload before issuing a signed receipt.
- The sender verifies the remote Ed25519 receipt, event ID, recipient/sender
  identities, timestamp, nonce, and exact envelope digest before acknowledging
  the SQLite lease. An unsigned, stale, mismatched, or altered receipt cannot
  mark an event delivered.
- Duplicate deliveries are idempotent; conflicting event IDs are rejected.
  Expired leases are reclaimable after restart. Transient transport failures
  keep events PENDING with bounded exponential backoff rather than dead-lettering
  them merely because a peer is offline. Permanent protocol/cryptographic
  failures can enter the existing dead-letter state.
- Inbound payload bytes are persisted in the local SQLite inbox only after
  successful E2E authentication/decryption. The database remains local to each
  independently operated peer.

The daemon's existing cycle interval, workflow schedules, triggers, concurrency
groups, and cancellation settings are not changed. The worker is bounded to two
peers and one event per peer per cycle so it cannot monopolize the existing
federation loop. When an admitted peer has no pending event, the daemon queues
one small encrypted cycle heartbeat for that peer; it does not enqueue another
heartbeat while any work remains pending, preventing an offline peer from
creating an unbounded heartbeat backlog.

### Scope and evidence boundary

This implements the transport path and its testable protocol contract; it does
not create remote operators, enable consent on their devices, or provision
persistent public nodes. Real delivery requires both endpoints to run a
compatible daemon with local consent enabled and an active bilateral grant.
A successful unit/CI test is not evidence of a live independent-node exchange.
The runtime report exposes leased, delivered, retried, and rejected counts so
real deployments can be evaluated without treating queued work as delivered.
