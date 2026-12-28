# Browser federation and replicated state contract

## Signed signaling-room identity

The WSS relay now requires each browser to prove possession of its Ed25519 identity before joining a room. The signed join binds the room, protocol version, peer ID, public key, fresh random nonce and issue time. The relay derives the expected peer ID from the supplied public key, verifies the signature and rejects stale or replayed join nonces.

This is only signaling-room admission: the relay does not grant federation membership, BASIC capabilities or access to application data. The bilateral data-channel handshake, scoped consent and native/browser admission receipts remain separate. The relay requires an exact allowlisted `Origin` (including rejecting a missing Origin) and keeps a bounded, 120-second, process-local replay cache for up to 100,000 join nonces; when full, it fails closed with `JOIN_REPLAY_CACHE_CAPACITY`. Deployments with multiple relay instances still need connection affinity or a shared replay store before claiming cross-instance replay protection or room continuity. One reachable relay remains sufficient for signaling; additional independently operated relays improve availability, not authority.

## Current transport module

`web/hostless-federation.js` adds a browser WebRTC DataChannel transport. Two independent browser contexts can use it when the operator supplies **at least one reachable WSS signaling relay** implementing the relay envelope documented below. Additional relays improve availability but are not a protocol requirement. Relays are discovery/signaling only; application payloads are sent over WebRTC and authenticated with Ed25519 signatures.

The browser API is opt-in:

```js
const node = new window.IAOGPTHostlessFederation({
  signalingUrls: ["wss://operator-relay.example/v1/browser-signaling/iaogpt-public-v1"],
  roomId: "deployment-specific-room",
  onMessage: message => { /* validate application schema before acting */ },
  onStatus: status => { /* audit status */ }
});
await node.start();
await node.connectPeer(remotePeerId);
await node.send({ kind: "task", value: "..." });
```

No relay URL is bundled or implied. When a relay is configured, peers automatically discover room members and negotiate WebRTC connections; without a relay, first contact can be exchanged manually through a user-controlled invitation. A relay must accept `{type:"join",room,peerId}`, forward `{type:"signal",room,from,to,payload}` to room members (excluding sender), and preserve offer/answer/ICE payloads. Configure relays only when their operators explicitly permit this traffic. WebRTC uses STUN for connectivity discovery; restrictive NATs may require a separately consented TURN or libp2p Circuit Relay fallback.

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
6. If there is no authorized persistent peer or durable volume, report `BLOCKED_HOST_REQUIRED`; browser IndexedDB is a local cache/outbox, not a 24/7 replica or guaranteed durable storage.

## Evidence boundary

The Chromium fixture demonstrates two independent live browser peers in isolated contexts, using local loopback signaling relays. It is a browser transport test, not proof of independently hosted or persistent replica nodes.

The repository now includes `tests/browser-federation-e2e.mjs` and `.github/workflows/browser-federation-e2e.yml` for two isolated Chromium contexts and loopback WSS relay fixtures. The test fixture may use multiple relays to exercise redundancy; this is not a production minimum. The test records independent A/B logs and exercises mutual signed hello, duplicate-frame suppression, peer disconnect/reconnect, and one-time delivery. Its result is not accredited until the workflow completes successfully and its artifacts are inspected. Even a passing loopback test does not prove ICE traversal across independent networks or public relay availability.

The production relay service or an authorized native endpoint, external peer discovery from independent networks, real-network ICE traversal, independent durable replica adapters, readback-verifiable quorum receipts, kill/restart recovery, and an authorized persistent host remain acceptance gates. Do not mark the system deployed or sovereign until retained logs and independent-node artifacts prove those gates. Keep `BLOCKED_HOST_REQUIRED` while no authorized persistent node and durable volume exist.


## Automatic BASIC admission from the new chat

The sole public chat, `web/iaogpt-gpt.html`, loads `web/hostless-federation.js`
and `web/iaogpt-automatic-admission.js`. Clicking **New Chat** is the explicit
local consent action. The browser creates or reuses its Ed25519 identity,
persists a limited BASIC consent document in IndexedDB, and starts automatic
room discovery.

A browser peer is marked `ADMITTED_SCOPED` in its local admission store only
after it has verified the remote peer's key-to-PeerID binding, signed BASIC
consent, fresh challenge and signed acknowledgement bound to both challenges.
The peers then exchange a signed application probe and verify its signed
receipt. This status is scoped to the browser WebRTC session; it is not evidence
that a native libp2p node is persistent or that a remote durable replica exists.

### Signaling relay deployment contract

`web/federation-bootstrap.json` is the public browser bootstrap configuration.
Automatic room discovery requires at least one reachable WSS origin. Multiple independently operated relays are recommended for resilience, but a single relay is sufficient for signaling and is never a membership authority. The configured
URLs must use the route:

`wss://operator-host/v1/browser-signaling/iaogpt-public-v1`

Any independently operated IAO API node can opt into the signaling relay by
setting `IAO_BROWSER_SIGNALING_RELAY_ENABLED=true` and allowing the public chat
origin in `IAO_CORS_ORIGINS`. The relay forwards only bounded WebRTC
offer/answer/ICE envelopes. It does not store messages, authenticate peers,
admit members, grant capabilities, or become a federation coordinator.

Different URL origins do not prove different operators. Before publishing
relay URLs in the bootstrap file, verify that each endpoint is reachable over
WSS, controlled by an independently consenting operator, and running the
current relay protocol. The bootstrap list is intentionally empty until that
verification exists. Do not use public third-party relays or ephemeral Actions
runners as production peers.

### Current evidence boundary

- The local Chromium A↔B E2E test validates mutual signed consent, nonce-bound
  acknowledgements, local admission persistence, and a signed application
  receipt using loopback WSS fixtures.
- The API relay implementation is opt-in and has no deployed public endpoint.
- `signaling_urls=[]` and `active_signaling_relays_verified=0`; therefore
  public automatic discovery and phone admission remain blocked.
- Browser IndexedDB admission records are local to each browser profile.
  Durable independent replication, quorum receipts, process-independent
  readback and recovery after loss of the last copy remain unproven.
- Do not claim `PHONE_PEER_INDEPENDENTLY_ADMITTED` or full external federation
  accreditation until a phone connects to independently operated peers over
  the public Internet and retained evidence proves these conditions.


## Browser-to-native admission bridge (2026-12-27)

The new chat can now negotiate directly with an operator-controlled native IAOGPT API; this path does not require a browser signaling relay.

### Operator opt-in

The native API operator must explicitly configure:

- `IAO_FEDERATION_BROWSER_AUTO_ADMISSION=true`
- `IAO_CORS_ORIGINS=https://alejandrofrigo.github.io` (plus only additional origins the operator intentionally authorizes)
- A persistent `IAO_STATE_DIR` volume for the federation peer registry and browser message inbox.

The API must be reachable at an HTTPS origin. The browser bootstrap lists only verified, operator-authorized origins under `native_endpoints`. The repository bootstrap currently leaves this list empty; no public API endpoint has been authorized or verified for it. The operator must provide persistent storage for the peer registry, `browser-admission-state.sqlite3` (one-time challenges and signed consent receipts), and `browser-session-inbox.sqlite3`.

### Admission sequence

1. The browser creates/reuses a non-exportable Ed25519 identity and acts only after the operator clicks **Nuevo chat**.
2. The browser requests a one-time challenge from `POST /fed/v1/browser/challenge`. The native API signs the challenge with its persistent federation identity.
3. The browser verifies the native signature, signs a BASIC consent statement, a publication and a response bound to the one-time challenge.
4. `POST /fed/v1/browser/admission` validates the browser publication, the consent signature, the native challenge signature, the browser proof-of-possession and the replay-protected challenge. It enrolls the browser identity in the native node's persistent peer registry with only the offered `federation.message` metadata capability and no remote execution, storage, relay or private-data grants.
5. The native node returns a signed `ADMITTED_SCOPED` receipt identifying the peer as `BROWSER_SESSION_PEER`.
6. The native API stores the signed consent/publication/receipt in `browser-admission-state.sqlite3`; one-time challenges are also persisted and atomically consumed so multiple API workers can validate the same challenge without process-local state. The browser sends a signed BASIC application probe to `POST /fed/v1/browser/message`. The native API revalidates the stored consent, enrolled identity, signature, lease, timestamp, capability and nonce, then writes the message to a SQLite inbox with WAL and `synchronous=FULL` before returning a signed durable-storage receipt. Per-peer message intake is rate-limited and inbox rows older than 30 days are pruned.
7. The browser verifies both native receipts and stores the admission evidence in IndexedDB.

### Scope and limitations

- This proves a browser-session peer and a durable message accepted by one operator's native API. It does **not** prove the browser itself is a persistent 24/7 libp2p node.
- The browser's capability offer is `federation.message`; the native node grants no tool execution capabilities to the browser.
- The native registry entry is leased and persisted by the operator's API process. A browser closing its tab does not make the browser a persistent peer.
- The message inbox is durable on that native node, but one inbox copy is not distributed replication or quorum. A second independent native node and source-loss recovery test are still required.
- The bridge is opt-in and checks the request Origin against `IAO_CORS_ORIGINS`. This is a browser-origin restriction, not proof of operator independence.
- The public bootstrap intentionally contains `native_endpoints: []` until an operator-controlled endpoint is actually deployed, authorized, TLS-verified and externally checked. Never invent an endpoint or use an unapproved third-party service.
