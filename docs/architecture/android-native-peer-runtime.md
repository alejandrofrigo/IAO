# Android native persistent peer runtime: implementation contract

**Date:** 2026-12-27  
**Scope:** turn the existing Rust mobile edge core into an explicitly user-authorized Android native peer, without claiming that a browser tab or scheduled worker is a persistent node.

## Verified repository baseline

- `mobile/rust/edge-core/Cargo.toml` already builds a Rust library as `cdylib`, `staticlib` and `lib`, and declares UniFFI 0.29.
- The crate already depends on libp2p 0.56 with TCP, QUIC, Noise, Yamux, Identify, Kademlia, request-response, Circuit Relay, AutoNAT and DCUtR features.
- `mobile/rust/edge-core/src/lib.rs` exports UniFFI scaffolding, an `EdgeNode` API, bounded frame encoding, storage quota enforcement and Ed25519/libp2p replica-receipt verification.
- The checked PR branch contains no Android application module or AndroidManifest/service wrapper at the paths inspected. A Rust library alone is not an installed Android service.
- `mobile/rust/edge-core/src/host.rs` composes Identify, mDNS, Ping, request-response, Kademlia, a Circuit Relay client, AutoNAT and DCUtR. The relay server is compiled only with the `server-node` feature, so the phone is not silently made a relay host.
- The mobile Rust feature list does not enable libp2p GossipSub. Any Android implementation that needs pub/sub must either add and test it or use the existing request-response/DHT discovery model deliberately; it must not claim GossipSub on mobile today.
- mDNS is local-network discovery, not global Internet discovery. Kademlia needs reachable bootstrap peers; `EdgeNode.bootstrap_peer()` accepts explicit multiaddresses and caches only persistable public hints. No verified public bootstrap peer is currently configured, so the mobile core's presence in the repository does not prove global discovery.
- The browser-to-native HTTPS admission endpoints in PR #402 are an authenticated client/server bridge. They do not make the browser a libp2p host and do not establish a direct browser-to-native libp2p transport.

## Android execution model from platform documentation

Android background execution is managed by the operating system. A browser tab, Web Worker or Service Worker cannot be treated as an always-on peer. WorkManager is appropriate for durable scheduled tasks, retries and reconciliation across app restarts/reboots, but it is not a continuously listening P2P socket host.

For an explicitly user-started, user-visible messaging session, evaluate an Android foreground service using the `remoteMessaging` foreground-service type where the app's actual behavior qualifies. Android 14+ requires the service type and its matching permission to be declared. The service must display an ongoing notification, expose a clear stop action, and stop promptly when the user disables peer participation. Do not select `dataSync` merely as a workaround: Android 15 imposes a six-hour-per-24-hour limit on background `dataSync` foreground services. Android 12+ also restricts starting foreground services from the background; Android 16 applies job quotas to background jobs started from foreground services.

WorkManager should schedule bounded maintenance (reconnect attempts, queued replication repair, expiry cleanup and evidence upload) with network/battery constraints and exponential backoff. It must not be used to claim continuous reachability. A reboot receiver must not silently re-enable peer hosting; after reboot, the app may schedule reconciliation and require an eligible, explicit user action to resume the visible peer session.

## Required native architecture

1. **Android shell:** create a maintained Android application module, declare only justified permissions, and implement a foreground service with an ongoing notification and explicit Start/Stop controls.
2. **Rust bridge:** generate and package UniFFI bindings for supported Android ABIs. Keep the long-lived libp2p host lifecycle owned by the Android service, not by an Activity or WebView.
3. **Identity:** store the Ed25519 private key using Android Keystore-backed key protection or a documented native secure-storage design. Never export the private key to JavaScript. Bind the libp2p PeerId to the public key and verify the binding on every admission.
4. **Consent:** require an explicit opt-in for this phone to act as a peer. Consent is scoped and revocable; storage, relay, bandwidth and battery budgets are separate opt-ins. BASIC messaging consent does not grant relay hosting or replica storage.
5. **Networking:** use the existing Rust libp2p TCP/QUIC, Noise/Yamux, Identify, Kademlia, request-response, AutoNAT, Relay v2 client and DCUtR implementations. The phone is not a relay server in the current build. Add GossipSub only if a tested mobile use case requires it. Configure one or more independently operated public DHT bootstrap peers before claiming global discovery; mDNS alone is LAN-only. Detect direct versus relayed paths and never advertise private/unreachable addresses.
6. **Durability:** use app-private persistent storage for the peer identity, append-only journal, outbox, replay/deduplication state and signed receipts. Do not count Android cache, browser IndexedDB or ephemeral process memory as a durable replica.
7. **Lifecycle:** handle connectivity changes, Doze, process death, service stop, app update and device reboot. WorkManager performs deferred reconciliation; it does not substitute for the active foreground peer service.
8. **Safety and resource limits:** enforce user-configured network/battery/storage quotas, backpressure, bounded queues, rate limits and capability allowlists. A peer must withdraw its advertisements and release relay reservations when stopped or revoked.

## Acceptance sequence

- Build the Android application and Rust native library for the declared ABIs; verify generated UniFFI bindings and package contents.
- Start and stop the peer only through explicit user controls; verify the foreground notification and revocation behavior.
- Run instrumented tests across process death, app restart, reboot, Doze and network changes. Verify that deferred WorkManager jobs reconcile state but do not claim a continuously open socket.
- Connect the phone to an independently operated native peer over the public Internet. Record both endpoints' PeerIDs, observed network paths, signed challenges, bilateral scoped consent, message and signed receipt.
- Verify a direct path when possible and a separately consented relay path when required; remove the relay and prove direct upgrade or an honest disconnected state.
- Replicate an explicitly consented test block to another independent durable peer, verify its signed receipt and read it back after the source copy is made unavailable.
- Only after those external tests pass may the phone be labeled `PERSISTENT_NATIVE_PEER` or satisfy `PHONE_PEER_INDEPENDENTLY_ADMITTED`.

## Current status and blockers

**Implemented:** reusable Rust edge-core, libp2p transport dependencies, UniFFI scaffolding, receipt verification and storage quota primitives.

**Not yet implemented/proven:** Android application module, foreground-service wrapper, generated Android bindings/package, Android Keystore identity integration, lifecycle tests, real phone-to-independent-peer public Internet session, and durable cross-operator replication/recovery.

Therefore the current phone/browser flow remains a browser-session or client session. Do not label it a persistent phone peer. This plan requires no paid host, no Cloudflare dependency, no device takeover, and no changes to the new chat design or existing scheduled GitHub cycles.

## Official platform references

- Android WorkManager persistent work and reboot-aware scheduling: https://developer.android.com/develop/background-work/background-tasks/persistent
- Android foreground-service types, including `remoteMessaging`: https://developer.android.com/develop/background-work/services/fgs/service-types
- Android restrictions on starting foreground services from background: https://developer.android.com/develop/background-work/services/fgs/restrictions-bg-start
- Android 15 foreground-service timeouts: https://developer.android.com/develop/background-work/services/fgs/timeout
- Android 16 foreground-service/job quota changes: https://developer.android.com/develop/background-work/services/fgs/changes
