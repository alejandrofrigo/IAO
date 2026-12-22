# IAOGPT sovereign bilateral admission on the active libp2p transport

## What is wired

The persistent libp2p node registers a second native stream protocol,
`/iao/sovereign/1.0.0`, on the same host that already serves the federation
protocol. Its local admission and replay state is persisted in
`federation/sovereign-peer-ledger.sqlite3`.

The protocol uses the PR #247 Ed25519 offer, acceptance, signed application
message, and SQLite ledger primitives. Both endpoints issue a capability-
scoped offer and sign acceptance of the other endpoint's exact offer. Each
endpoint writes its own local admission only after verifying both signatures
and the Peer ID/public-key binding to the authenticated libp2p stream.

The recurring node cycle attempts a bounded signed heartbeat exchange with
already identity-verified peers when local consent is enabled. A heartbeat
counts only after the remote signed receipt is verified. A peer that does not
support the sovereign protocol, refuses consent, has an expired offer, or
fails signature/identity/replay checks remains unadmitted. Failure is isolated
to that peer and does not stop discovery or the existing cycle.

## Safety boundaries

- Discovery and transport authentication are not admission.
- No capability is granted by DHT discovery, bootstrap contact, or the old
  compatibility handshake.
- Both peers must explicitly enable local consent and support this protocol.
- The only automatic application exchange added by this integration is the
  bounded `federation.message` cycle heartbeat.
- Remote code is never executed.
- Existing federation protocol handlers, schedules, cron expressions,
  concurrency groups, and cancellation policies are not changed.
- No central service, hosted coordinator, Cloudflare, Vercel, Render, SSH, or
  paid hosting dependency is introduced.

## Evidence and remaining gates

The runtime report exposes the sovereign protocol ID, local ledger path,
consent state, verified signed-message receipts, and per-cycle failures.
These counters are runtime observations, not proof of global autonomy.

This integration does not by itself prove independent operators, durable
remote shard storage, remote restart, source-loss recovery, bootstrap-free
operation, or worldwide reachability. Shard storage and retrieval streams are now gated by the bilateral ledger and
operation-specific capability leases. Storage still requires the existing
resource admission and signed receipt path. These code-level gates do not
prove a live remote replica or source-loss recovery; those require real remote
peer receipts, persistence/restart, and successful recovery evidence.
