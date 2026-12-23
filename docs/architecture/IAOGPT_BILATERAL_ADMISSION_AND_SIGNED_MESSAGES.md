# Bilateral admission and signed application messages

Status: implementation foundation; public-network operation is not yet proven.

## What this change makes executable

- A discovered candidate is not a member and cannot send accepted application messages.
- The initiating peer signs a scoped consent offer bound to the recipient Peer ID, its own persistent Ed25519 identity, an explicit capability list, a storage ceiling, a nonce, and an expiry.
- The receiving peer signs acceptance of the exact offer digest. Altering the offer, recipient, scope, quota, or expiry invalidates the acceptance.
- Each peer stores its own admission decision in a local SQLite ledger. There is no shared membership database or central admission authority.
- Application messages carry an Ed25519 signature, sender and recipient Peer IDs, sender public-key identity, capability, unique message ID and nonce, monotonic per-sender sequence, payload digest, and short expiry.
- The receiver checks local admission, capability scope, expiry, identity binding, signature, and replay/sequence reuse before accepting the message.
- Local revocation immediately prevents subsequent messages from that peer.

## How this applies to current observations

The three previously observed libp2p transport authentications remain transport observations. They are not automatically promoted. The 161 DHT candidates remain unverified candidates. A peer becomes ADMITTED_SCOPED only after a valid bilateral signed consent exchange and local persistence on the receiving side.

## Replication gate

The existing encrypted shard store and signed replica-receipt verifier remain separate from admission. A future network integration must send shard operations only over an admitted stream with the corresponding edge.shard.store / edge.shard.fetch scope, verify the remote receipt against the authenticated peer identity and exact manifest/shard digest, and record it durably. A replica is not healthy merely because a peer was discovered, connected, or claimed to store data.

## Non-regression and sovereignty

This module is a local protocol primitive, not a central service. Each peer maintains its own ledger and keys. It introduces no hosted registry, external API, mandatory bootstrap, Cloudflare, Vercel, Render, SSH host, or paid infrastructure. It does not execute remote code.

No existing scheduled workflow, cron, concurrency group, or recurring job is changed or cancelled by this PR. CI validates the local state machine only; it does not prove that any of the three previously observed peers consented, exchanged application messages, stored shards, restarted, or recovered data after source loss.

## Remaining integration gates

1. Wire this ledger into the live libp2p stream lifecycle without treating DISCOVERED_UNVERIFIED as admitted.
2. Replace the legacy boolean hello consent with a two-document offer/acceptance exchange on the live stream and persist both sides' local decision.
3. Require signed application envelopes on replication store/fetch requests and signed acknowledgements on responses.
4. Drive the existing encrypted shard replication API only across admitted peers and verify durable remote receipts.
5. Prove remote restart and source-loss recovery using two independently operated public peers. Until that evidence exists, report zero verified independent replicas.
