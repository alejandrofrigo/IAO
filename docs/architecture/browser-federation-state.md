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

No relay URL is bundled or implied. Remote peer IDs must currently be exchanged out-of-band; automatic room-member discovery is not implemented. A relay must accept `{type:"join",room,peerId}`, forward `{type:"signal",room,from,to,payload}` to room members (excluding sender), and preserve offer/answer/ICE payloads. Configure relays only when their operators explicitly permit this traffic. WebRTC uses STUN for connectivity discovery; restrictive NATs may require a separately consented TURN or libp2p Circuit Relay fallback.

## Security and delivery semantics

- Ed25519 identity is generated in the browser and the non-extractable CryptoKeyPair is stored in IndexedDB. Peer ID is SHA-256 of the raw public-key encoding.
- Each peer sends a signed hello binding protocol, peer ID, random challenge and issue time. Data and ACK frames are rejected until that peer's signed hello has been verified on the channel. This is mutual proof of possession, not a certificate from a global authority.
- Every data envelope is signed; receiver checks key-to-peer-ID binding, signature, size and message ID. Sender persists each message before transmission. Reconnect replays the outbox; receiver stores seen IDs in IndexedDB before acknowledging; sender validates the signed ACK against the peer ID before removing the outbox item.
- Delivery remains **at-least-once transport**. Durable receiver deduplication prevents repeat callback delivery after a successful IndexedDB write, but it does not make arbitrary application side effects exactly-once; applications must make processing idempotent and handle a crash between callback side effects and ACK.
- Application messages are data only. This module does not execute remote code, grant capabilities, or treat discovery as consent.

## Replication and rehydration

1. Each node writes immutable, content-addressed state records locally before announcing their CID and signed metadata.
2. Replicas verify author signature, schema/version, CID hash, monotonic sequence and parent/head relation before accepting a record.
3. Maintain a per-author append-only log; exchange signed head vectors and request missing ranges. Resolve concurrent updates using explicit CRDT types or deterministic application-specific conflict rules; never use wall-clock time as the sole ordering authority.
4. Replicate encrypted blocks to at least two independently operated, consented peers. A replica receipt includes CID, peer identity, durable-storage capability, retention lease and timestamp. Only count durable acknowledgements from peers that actually fsync to persistent storage.
5. On restart, rehydrate from local IndexedDB first, then fetch verified missing blocks from peers, verify CID and signature, rebuild indexes, and replay the log idempotently. Keep unconfirmed writes in an outbox until quorum receipts arrive.
6. If there is no authorized persistent peer or durable volume, report `BLOCKED_HOST_REQUIRED`; browser IndexedDB is a local cache/outbox, not a 24/7 replica or guaranteed durable storage.

## Evidence boundary

The module is an implementation increment, not a completed federation claim. The relay service, two independent live browser peers, ICE traversal across real networks, durable receiver-side deduplication, signed ack verification, replicated block store, quorum receipts, kill/restart recovery, and independent-network evidence remain acceptance gates. Do not mark the system deployed or sovereign until these tests produce retained logs and artifacts.
