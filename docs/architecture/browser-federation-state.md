# Browser federation and replicated state contract

## Current transport module

`web/hostless-federation.js` adds a browser WebRTC DataChannel transport. Two independent browser contexts can connect directly after exchanging signed peer cards and SDP out-of-band. Optional peer-operated WSS relays provide discovery/signaling convenience; no relay URL, hosted directory, or global registry is bundled or required for manual first contact. Relays are discovery/signaling only; application payloads are sent over WebRTC and authenticated with Ed25519 signatures.

The browser API is opt-in and the `New Chat` action automatically creates or reuses a non-extractable Ed25519 identity, signs BASIC membership consent, and starts the peer transport. BASIC grants only `federation.message`; it explicitly denies remote task execution, storage contribution, relay hosting, federated memory sync, device control, and private-data access. Any additional capability requires its own bilateral authorization.

The public chat has no CDN model runtime or hosted model download. It detects only a local Ollama instance on `127.0.0.1:11434`; if no local model is available, it remains a BASIC peer messenger and does not silently request remote compute.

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

No relay URL is bundled or implied. Remote peer IDs must currently be exchanged out-of-band when no peer-operated relay is configured; automatic room-member discovery without a bootstrap peer is not implemented. A peer-operated relay, when used, must accept `{type:"join",room,peerId}`, forward `{type:"signal",room,from,to,payload}` to room members (excluding sender), and preserve offer/answer/ICE payloads. Configure relays only when their operators explicitly permit this traffic. WebRTC uses STUN for connectivity discovery; restrictive NATs may require a separately consented TURN or libp2p Circuit Relay fallback.

## Security and delivery semantics

- Ed25519 identity is generated in the browser and the non-extractable CryptoKeyPair is stored in IndexedDB. Peer ID is SHA-256 of the raw public-key encoding.
- Each peer sends a signed hello binding protocol, peer ID, random challenge and issue time. Data and ACK frames are rejected until that peer's signed hello has been verified on the channel. This is mutual proof of possession, not a certificate from a global authority.
- Every data envelope is signed; receiver checks key-to-peer-ID binding, signature, size and message ID. Sender persists each message before transmission. Reconnect replays the outbox; receiver stores seen IDs in IndexedDB before acknowledging; sender validates the signed ACK against the peer ID before removing the outbox item.
- Delivery remains **at-least-once transport**. Receiver deduplication uses an atomic IndexedDB `add` claim so concurrent duplicate frames cannot both win the same message ID. This prevents repeat callback delivery after a successful claim, but it does not make arbitrary application side effects exactly-once; applications must use the supplied stable `idempotencyKey` and handle a crash between callback side effects and the applied marker/ACK.
- Replicated-store writes resolve only after the IndexedDB transaction `oncomplete` event. This confirms browser database transaction commit, not hardware-level fsync or protection from browser profile loss.
- Rehydration reports `deliverySemantics: at-least-once-handler-must-be-idempotent`. The application handler must persist the idempotency key with its own side effect; the browser store cannot atomically commit an arbitrary external side effect and its local applied marker.
- Application messages are data only. This module does not execute remote code, grant capabilities, or treat discovery as consent.

## Remote replica adapter contract

`web/hostless-replica-http-adapter.js` adds an opt-in HTTPS client adapter. The FastAPI replica routes are disabled by default; an independently operated node must explicitly set `IAO_REPLICA_NODE_ENABLED=true` and provide a persistent `IAO_REPLICA_STATE_DIR`. It refuses non-HTTPS endpoints, omits browser credentials, rejects redirects, and exposes:
- `POST /v1/replica/blocks` with the signed block, requested retention lease, and durability flag.
- `GET /v1/replica/blocks/{cid}` for readback after local loss.

The remote peer must return a receipt signed by the Ed25519 key matching the configured PeerID. The store independently checks the receipt signature, CID, PeerID and retention claim; rehydration rechecks the block CID and author signature. This client adapter is not a remote peer server: no public endpoint, independent storage node, persistent retention guarantee, or readback receipt has been provisioned or proven. Treat adapter integration as pending until an independently operated peer implements this contract and a cross-process store/fetch/restart test succeeds.

## Replication and rehydration

1. Each node writes immutable, content-addressed state records locally before announcing their CID and signed metadata.
2. Replicas verify author signature, schema/version, CID hash, monotonic sequence and parent/head relation before accepting a record.
3. Maintain a per-author append-only log; exchange signed head vectors and request missing ranges. Resolve concurrent updates using explicit CRDT types or deterministic application-specific conflict rules; never use wall-clock time as the sole ordering authority.
4. Replicate content-addressed blocks to at least two independently operated, consented peers; encrypt sensitive payloads client-side before upload. A replica receipt includes CID, peer identity, durable-storage capability, retention lease and timestamp. Only count durable acknowledgements from peers that actually fsync to persistent storage.
5. On restart, rehydrate from local IndexedDB first, then fetch verified missing blocks from peers, verify CID and signature, rebuild indexes, and replay the log idempotently. Keep unconfirmed writes in an outbox until quorum receipts arrive.
6. If there is no authorized persistent peer or durable volume, report `NO_AUTHORIZED_DURABLE_PEER`; browser IndexedDB is a local cache/outbox, not a 24/7 replica or guaranteed durable storage. A durable peer may run on any compatible device and transport; no Linux host, SSH, Docker, or central server is required.

## Evidence boundary

The Chromium fixture demonstrates two independent live browser peers in isolated contexts, using local loopback signaling relays. It is a browser transport test, not proof of independently hosted or persistent replica nodes.

The repository now includes `tests/browser-federation-e2e.mjs` and `.github/workflows/browser-federation-e2e.yml` for two isolated Chromium contexts and two loopback WSS relay fixtures. The test records independent A/B logs and exercises mutual signed hello, duplicate-frame suppression, peer disconnect/reconnect, and one-time delivery. Its result is not accredited until the workflow completes successfully and its artifacts are inspected. Even a passing loopback test does not prove ICE traversal across independent networks or public relay availability.

The production relay service, external peer discovery, real-network ICE traversal, independent durable replica adapters, readback-verifiable quorum receipts, kill/restart recovery, and an authorized persistent host remain acceptance gates. Do not mark the system deployed or sovereign until retained logs and independent-node artifacts prove those gates. Keep `NO_AUTHORIZED_DURABLE_PEER` until an independently controlled, explicitly consented peer demonstrates durable storage and verified readback.
