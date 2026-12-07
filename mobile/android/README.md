# IAOGPT Android edge client

This is a native Android application foundation (minSdk 26) for voluntary,
storage-only edge participation.

## Safety and current scope

- Participation is disabled until the device owner explicitly enables it in the app.
- The owner can pause/revoke participation from the same screen.
- The vault accepts ciphertext only, validates SHA-256, uses atomic file replacement,
  and enforces a hard 500,000-byte (0.5 MB decimal) total device quota / 256-object ceiling.
- After one-time activation, shard assignment and receipt handling are intended to be automatic; no per-fragment prompt is required.
- Android package installation still uses the platform installer; IAOGPT does not silently install itself.
- Received data is never executed. The app does not request access to personal files,
  contacts, messages, microphone, camera, or location.
- Background work is constrained to unmetered connectivity and a non-low battery.
- The JSON frame codec matches the IAOGPT libp2p framing convention.

**Integration status:** the shared Rust/libp2p host and Kotlin UniFFI adapter now provide native start/dial/status, consent-gated ciphertext store/fetch, signed-receipt verification and DHT provider lookup. The Android app's current `MainActivity` still uses the earlier local offer flow; it does not yet invoke `EdgeParticipationController` or connect the owner-facing screen to the Rust host. Therefore this package is not yet a qualified, live P2P phone node. Independent-network physical-device tests, relay/NAT traversal and signed admission-offer verification remain required.

Build with Gradle 8.9 and JDK 17:
`gradle :app:assembleDebug`.


## Shared Rust Swarm bridge

The Android module now includes `RustEdgeP2PTransport`, a UniFFI adapter for the
shared Rust libp2p host. The Android build consumes the generated Kotlin bindings
and native libraries from `src/main/jniLibs`. CI generates the bindings, cross
compiles `arm64-v8a` and `x86_64`, and compiles the Android application against
that bridge.

The adapter exposes explicit `start`, `dial`, `status`, and `stop` operations.
It does not yet serve or replicate edge shards; no active federation participation
is claimed until the authenticated shard protocol and signed receipt flow are
connected.


## Explicit-consent lifecycle controller (2026-12-07)

- Added `EdgeParticipationController` to persist an owner-approved storage offer (directory, byte quota and pinned Ed25519 publisher key) before native activation.
- The controller rejects quotas above 500,000 bytes and malformed publisher-key pins. A missing, incomplete or invalid preference is treated as disabled.
- On process recovery it restores only the previously persisted offer; it does not enroll a new device. Native activation failures clear consent and stop the host. Pause/revoke clears local consent before disabling storage and stopping the host.
- The controller is an integration component, not yet wired to a shipped Android screen or WorkManager background schedule. The application must call `enableByOwnerAction` only from a deliberate owner action after validating the signed admission offer. Physical-device lifecycle and reboot tests remain required.


## Independent-network qualification

See [ADR-018](../../docs/ADR-018-two-device-independent-network-qualification.md) for the reproducible two-device handshake, consent-gated store/receipt/fetch, restart, revocation and multi-peer mesh acceptance protocol. The protocol is prepared; no physical-device result is claimed.
