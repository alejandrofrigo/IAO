# IAOGPT iOS edge client core

This Swift package provides the native iOS storage-vault and wire-frame core:
one-time local activation, ciphertext-only storage, SHA-256 verification, atomic
file writes, file protection on iOS, a hard 500,000-byte (0.5 MB decimal) total device quota, and the same four-byte
length-prefixed JSON frames used by the IAOGPT libp2p protocol.

After one-time activation, shard assignment is designed to proceed automatically without a per-fragment prompt. App installation still follows Apple's supported installation and security controls.

**Not yet a connected iOS peer or installable app:** the package includes a
conditional Swift adapter for the shared Rust/libp2p host, but it does not yet
link the generated UniFFI module and Rust static library into an Xcode app
target, register iOS BackgroundTasks, or prove a physical iPhone peer session.
The package tests validate the platform core; they do not prove live iOS
federation. Run tests on macOS with `swift test`.


## Shared Rust/libp2p adapter

`RustLibp2pEdgeTransport.swift` is the iOS adapter for the UniFFI-exported
`EdgeNode`. When the generated `iaogpt_mobile_edge_coreFFI` module and matching
Rust static library are linked into the host iOS app, it exposes Swarm start,
peer bootstrap, ciphertext store/fetch, status and stop through the shared Rust
runtime. The Ed25519 seed is created once and stored in the device-only
Keychain; the seed is passed to the Rust constructor at runtime and therefore
exists transiently in process memory.

The adapter is conditionally compiled with `canImport` so this Swift package's
standalone tests remain usable without the generated native module. The current
workflow generates Swift bindings and builds iOS static libraries as artifacts;
it does not yet link an Xcode app target or prove a physical iPhone peer session.
Storage remains disabled until the owner explicitly enables the local consent
store, and the per-device ceiling remains 500,000 bytes.


## Independent-network qualification

See [ADR-018](../../docs/ADR-018-two-device-independent-network-qualification.md) for the two-device and mesh test protocol. The Swift adapter remains conditional on the generated UniFFI module and is not yet linked into an installable iOS app target. No iPhone is counted as a live peer until the native library is linked, owner consent is wired to the adapter, and a physical independent-network store/receipt/fetch test passes.
