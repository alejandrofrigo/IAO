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

**Not yet a connected P2P node:** the Kotlin `EdgeP2PTransport` interface is a
transport boundary only. This build does not embed a libp2p implementation or
perform network shard exchange. The worker deliberately fails closed instead
of pretending to be enrolled. A compatible native libp2p Android transport,
Ed25519 identity/trust provisioning, and device-level integration tests remain
required before this app can join the live overlay.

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
