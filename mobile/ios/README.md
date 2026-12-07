# IAOGPT iOS edge client core

This Swift package links the shared Rust/libp2p runtime through a generated
UniFFI module and an XCFramework built for iOS device, iOS simulator and macOS
test hosts.

## Owner-controlled activation

- `EdgeParticipationController` exposes explicit owner activation, restoration, peer bootstrap, status and local revocation.
- Activation creates and verifies the Python-compatible Ed25519-signed storage offer before enabling the Rust node.
- The owner must supply and pin the trusted manifest publisher's Ed25519 public key; no trust anchor is embedded.
- The controller persists the signed offer, storage quota and publisher pin. Recovery validates the saved offer and restores only an earlier consent decision.
- Pause/revoke clears the persisted consent, disables storage and stops the native Swarm. Remote acknowledgement and deletion of remote replicas are not implied.
- The per-device storage ceiling is 500,000 bytes. Compute, CPU and memory participation remain disabled.
- The current iOS package has no Tor SOCKS/onion dialer. Its libp2p TCP/QUIC transport remains direct; do not describe iOS traffic as Tor-routed until an iOS Tor transport and physical test are implemented.

## Rust linking and tests

Run `bash mobile/ios/scripts/build-rust-xcframework.sh` on macOS with Xcode and the Rust Apple targets installed. The script generates UniFFI Swift bindings, builds device/simulator/macOS static libraries, packages the native FFI into `Frameworks/iaogpt_mobile_edge_coreFFI.xcframework`, and places the generated Swift source in the package target. Then run:

`swift test --package-path mobile/ios`

CI performs this linking step before testing the Swift package. This qualifies the shared library/package integration; it does not by itself prove a signed app distribution, iPhone background execution, public network reachability or physical peer exchange.

## Independent-network qualification

See [ADR-018](../../docs/ADR-018-two-device-independent-network-qualification.md). No iPhone is counted as a live peer until a physical independent-network store/receipt/fetch/restart/revocation test passes and its evidence is recorded.
