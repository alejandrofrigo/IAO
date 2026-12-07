# IAOGPT iOS edge client core

This Swift package provides the native iOS storage-vault and wire-frame core:
one-time local activation, ciphertext-only storage, SHA-256 verification, atomic
file writes, file protection on iOS, a hard 500,000-byte (0.5 MB decimal) total device quota, and the same four-byte
length-prefixed JSON frames used by the IAOGPT libp2p protocol.

After one-time activation, shard assignment is designed to proceed automatically without a per-fragment prompt. App installation still follows Apple's supported installation and security controls.

**Not yet a connected iOS peer or installable app:** this package does not
contain a concrete iOS libp2p host adapter, a signed Ed25519 resource-offer
implementation, an Xcode application target, or BackgroundTasks registration.
It is the tested platform core, not a claim of live iOS federation.
Run tests on macOS with `swift test`.
