# IAOGPT Android edge client

This is a native Android application foundation (minSdk 26) for voluntary,
storage-only edge participation.

## Owner-controlled activation

- The main screen now invokes `EdgeParticipationController` and the shared Rust/libp2p Swarm adapter.
- The owner explicitly activates storage. The app creates and verifies its Ed25519-signed storage offer before native activation.
- The owner must pin the trusted manifest publisher's 32-byte Ed25519 public key (64 lowercase hexadecimal characters). No publisher key is embedded or silently trusted.
- The controller synchronously persists the owner decision, private storage directory, quota and publisher-key pin before starting the native host. Invalid or missing state fails closed.
- On process recovery, only the previously accepted, still-valid signed offer and exact publisher pin are restored; no new enrollment occurs.
- Pause/revoke clears local consent first, disables serving and stops the native host. A signed revocation notice is queued locally; remote receipt or deletion is not presumed.
- The screen exposes the local PeerID/listener address and accepts a complete peer multiaddress for direct dialing/bootstrap. A connection is not counted as a replica or admitted device.

## Resource and data policy

- Ciphertext-only storage; maximum total per device is 500,000 bytes (0.5 MB decimal).
- CPU and memory compute opt-in remain zero; received fragments are opaque data and are never executed.
- The app does not request access to personal files, contacts, messages, microphone, camera, or location.
- Android package installation still uses the platform installer; IAOGPT does not silently install itself.
- The native host currently runs in the app process. A persistent Android foreground-service lifecycle and background reconnect policy have not yet been qualified.

## Native bridge

`RustEdgeP2PTransport` calls the UniFFI-generated Rust API for start, direct dial/bootstrap, status, storage enable/disable, shard store/fetch and signed receipt verification. CI generates Kotlin bindings, cross-compiles `arm64-v8a` and `x86_64`, and assembles the Android app.

Build with Gradle 8.9 and JDK 17:
`gradle :app:assembleDebug :app:testDebugUnitTest`.

## Installable qualification artifact

The `IAOGPT Android edge client` GitHub Actions workflow uploads the generated
`app-debug.apk` as a 30-day workflow artifact after the Android build and unit
tests pass. Download that artifact from the successful workflow run to install
on owner-controlled test phones. This is a debug/testing package, not a
production-signed release and not a Google Play publication. A production
release still requires a protected signing key, verified release process,
store/distribution review, and physical-device qualification; signing secrets
must never be committed to this repository.

## Independent-network qualification

See [ADR-018](../../docs/ADR-018-two-device-independent-network-qualification.md). The app now exposes the owner-consent and peer-dial controls needed to conduct the test. No physical two-phone result, public reachability, relay/NAT traversal or global mesh population is claimed until the signed evidence bundle is produced.
