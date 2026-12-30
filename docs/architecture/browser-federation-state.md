# Browser federation and replicated state contract

## Current transport module

`web/hostless-federation.js` adds a browser WebRTC DataChannel transport. Two independent browser contexts can use it when the operator supplies **at least two independent WSS signaling relays** implementing the relay envelope documented below. Relays are discovery/signaling only; application payloads are sent over WebRTC and authenticated with Ed25519 signatures.

The browser API is opt-in:

```js
const node = new window.IAOGPTHostlessFederation({
  signalingUrls: ["wss://relay-one.example/ws", "wss://relay-two.example/ws"],
  roomId: "deployment-specific-room",
  onMessage: message => { /* validate application schema before acting */ },
  onStatus: status => { /* audit status */ }
});
await node.start();
await node.connectPeer(remotePeerId);
await node.send({ kind: "task", value: "..." });
```

Browser discovery now has two replaceable paths: multi-relay Nostr carries expiring announcements, NIP-44-encrypted SDP/ICE, and only a limited encrypted signed-hello control message; a browser-native libp2p WebTransport probe tests DHT-sourced PeerIDs and multiaddrs. Neither path grants membership. Chat/application messages, synchronization frames, and binary artifact chunks travel only over direct authenticated WebRTC DataChannels after signed Ed25519 identity verification and bilateral BASIC consent. If a DataChannel is unavailable, application data remains in the local outbox; it is never downgraded to a Nostr relay. The Nostr cryptography bundle is built and served by IAOGPT itself; it does not fall back to executable CDN imports. Relay URLs remain configurable and replaceable; no single relay is an identity or membership authority.

## Security and delivery semantics

- Ed25519 identity is generated in the browser and the non-extractable CryptoKeyPair is stored in IndexedDB. Peer ID is SHA-256 of the raw public-key encoding.
- Each peer sends a signed hello binding protocol, peer ID, random challenge and issue time. Data and ACK frames are rejected until that peer's signed hello has been verified on the channel. This is mutual proof of possession, not a certificate from a global authority.
- Every data envelope is signed; receiver checks key-to-peer-ID binding, signature, size and message ID. Sender persists each message before transmission. Reconnect replays the outbox; receiver stores seen IDs in IndexedDB before acknowledging; sender validates the signed ACK against the peer ID before removing the outbox item.
- Delivery remains **at-least-once transport**. Receiver deduplication uses an atomic IndexedDB `add` claim so concurrent duplicate frames cannot both win the same message ID. This prevents repeat callback delivery after a successful claim, but it does not make arbitrary application side effects exactly-once; applications must use the supplied stable `idempotencyKey` and handle a crash between callback side effects and the applied marker/ACK.
- At startup, the peer requests the browser's persistent-storage mode with `navigator.storage.persisted()` / `navigator.storage.persist()` and reports whether the browser granted it. A denial or unsupported browser is visible in the runtime status; it never blocks messaging or silently counts as durable accreditation.
- Replicated-store writes resolve only after the IndexedDB transaction `oncomplete` event. This confirms browser database transaction commit, not hardware-level fsync or protection from browser profile loss.
- Rehydration reports `deliverySemantics: at-least-once-handler-must-be-idempotent`. The application handler must persist the idempotency key with its own side effect; the browser store cannot atomically commit an arbitrary external side effect and its local applied marker.
- Application messages are data only. This module does not execute remote code, grant capabilities, or treat discovery as consent.

## Replicated BASIC membership evidence

The browser transport now has a separate IndexedDB `received` store and signed `sync_request`, `sync_batch`, and `sync_ack` control frames. After mutual signed authentication, peers exchange missing records. A record is eligible for gossip only when it is an `IAOGPT_FEDERATION_MEMBERSHIP_EVENT_V1` event whose author signature, event hash, both BASIC consent records, and both signed handshakes verify. Each author event carries a monotonic sequence and previous-event hash; receivers persist verified events before acknowledging and can request missing events after restart.

This replication boundary is intentional: ordinary `IAOGPT_CHAT_MESSAGE_V1` content is stored locally and delivered to directly authenticated peers, but is **not** gossiped to third parties. The BASIC consent profile continues to deny `federated.memory.sync`, `storage.contribute`, remote task execution and device control. Membership evidence is federation metadata, not a grant to replicate private chat or personal memory.

The browser ledger is replicated between currently connected peers' IndexedDB stores. It is not a server-side durable replica, hardware fsync guarantee, BFT consensus, or quorum receipt. Browser profile deletion, storage eviction, device loss, and peers going offline can still remove all copies. The new browser E2E is designed to test persistence across a page restart and recovery after deliberately deleting one local record; its result remains unproven until the workflow and artifacts pass.

The separate `.github/workflows/browser-global-nostr-discovery.yml` matrix runs one peer on `ubuntu-latest` and another on `ubuntu-22.04`. Each runner discovers the other through public Nostr relays, authenticates over Ed25519, exchanges a signed chat message over direct WebRTC, and now sends a signed BASIC membership event that the other runner must independently verify and persist. The verifier cross-checks both peer IDs, event IDs, hashes, signer IDs, and artifacts. These are independent ephemeral GitHub runners—not independent operators or continuously running production devices.

## Remote replica adapter contract

`omega/replica_server.py` and `apps/replica/main.py` provide the actual self-hostable FastAPI replica peer. It is opt-in through `IAO_REPLICA_NODE_ENABLED=true`, stores signed immutable blocks in SQLite WAL with `synchronous=FULL`, reads each block back before issuing a signed Ed25519 receipt, persists the peer identity under `IAO_REPLICA_STATE_DIR`, and exposes status, block store/readback, challenge-based audit and signed peer discovery/announcement routes. Run it with `uvicorn apps.replica.main:app --host 0.0.0.0 --port 8765`; configure a persistent state directory and a publicly reachable HTTPS endpoint before advertising it. No paid provider is required by the peer software, but the operator must supply a device and network reachability.

`web/hostless-replica-http-adapter.js` is the browser client for that server. It requires HTTPS, verifies the SHA-256 content address, checks the receipt's PeerID against the hash of the advertised public key, verifies the Ed25519 signature over the exact receipt body, and checks the durable flag and retention lease. Its wire format is shared with `web/hostless-replicated-store.js`. The replicated store only counts unique, cryptographically verified peer receipts toward quorum.

## Replication and rehydration

1. Each node writes immutable, content-addressed state records locally before announcing their CID and signed metadata.
2. Replicas verify author signature, schema/version, CID hash, monotonic sequence and parent/head relation before accepting a record.
3. Maintain a per-author append-only log; exchange signed head vectors and request missing ranges. Resolve concurrent updates using explicit CRDT types or deterministic application-specific conflict rules; never use wall-clock time as the sole ordering authority.
4. Replicate content-addressed blocks to at least two independently operated, consented peers; encrypt sensitive payloads client-side before upload. A replica receipt includes CID, peer identity, durable-storage capability, retention lease and timestamp. Only count durable acknowledgements from peers that actually fsync to persistent storage.
5. On restart, rehydrate from local IndexedDB first, then fetch verified missing blocks from peers, verify CID and signature, rebuild indexes, and replay the log idempotently. Keep unconfirmed writes in an outbox until quorum receipts arrive.
6. If there is no authorized persistent peer or durable volume, report `BLOCKED_HOST_REQUIRED`; browser IndexedDB is a local cache/outbox, not a 24/7 replica or guaranteed durable storage.

## Evidence boundary

The Chromium fixture demonstrates two independent live browser peers in isolated contexts, using local loopback signaling relays. It is a browser transport test, not proof of independently hosted or persistent replica nodes.

The repository now includes `tests/browser-federation-e2e.mjs` and `.github/workflows/browser-federation-e2e.yml` for two isolated Chromium contexts and two loopback WSS relay fixtures. The test records independent A/B logs and exercises mutual signed hello, duplicate-frame suppression, signed BASIC membership-event replication, persistence across peer restart, recovery after deleting one local copy, and post-recovery delivery. Its result is not accredited until the workflow completes successfully and its artifacts are inspected. Even a passing loopback test does not prove ICE traversal across independent networks or public relay availability.

The production relay service, external peer discovery, real-network ICE traversal, independent durable replica adapters, readback-verifiable quorum receipts, kill/restart recovery, and an authorized persistent host remain acceptance gates. Do not mark the system deployed or sovereign until retained logs and independent-node artifacts prove those gates. Keep `BLOCKED_HOST_REQUIRED` while no authorized persistent node and durable volume exist.
