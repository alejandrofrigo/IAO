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
