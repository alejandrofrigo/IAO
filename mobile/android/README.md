# IAOGPT Android edge client

This is a native Android application foundation (minSdk 26) for voluntary Android edge participation. IAOGPT presents the invitation in the app; the owner explicitly accepts or rejects it.

## Owner-controlled activation

- The main screen presents IAOGPT's invitation and separates network-only participation from optional encrypted storage.
- For network-only participation, the owner checks the unchecked-by-default network permission and presses **Aceptar invitación de IAOGPT y activar P2P**. The app creates and persists an Ed25519-signed consent record bound to the device identity, with a 24-hour lease, 1 Mbps declared network scope, and explicit false values for storage, compute, code execution and private-data access.
- The foreground service refuses network activation or dialing without a valid signed network-consent record. Network-only sessions are non-sticky and do not silently resume after process death; the owner must explicitly activate them again.
- Optional storage is a separate action. It requires the network and battery permissions, a signed storage offer, the trusted publisher-key pin, and a 35% battery floor. It is capped at 500,000 bytes.
- The declared bandwidth value is not yet a transport-level traffic shaper; it is a signed resource grant, not a guaranteed hard rate ceiling.
- No verified IAOGPT bootstrap PeerID or public onion seed is configured in this repository yet. A node can now receive multiple independently operated bootstrap hints through the native host's `IAOGPT_BOOTSTRAP_PEERS` environment setting (comma-separated complete libp2p multiaddresses); hints are validated, capped, deduplicated and cached as untrusted transport hints. An owner may still enter a first peer manually. Authenticated Identify address exchange then performs peer exchange and feeds the IAOGPT-specific Kademlia routing table. No bootstrap hint is an authority, and no seed is hard-coded or fabricated.
- A fresh Android installation has no process environment bootstrap list by default; until a distributable, signed seed list or another independent discovery channel is configured, first contact remains manual. This implementation therefore enables multi-source bootstrap configuration and peer exchange, but does not claim automatic worldwide discovery or a live public mesh.
- Bootstrap operators should publish signed, independently verifiable peer descriptors and operate more than one replaceable endpoint. Operators must not share a single administrative key, hosting provider or failure domain. Onion seeds can be supplied as normal libp2p onion multiaddresses when a reachable Tor transport is available; Tor-only dialing remains fail-closed.
- The owner must pin the trusted manifest publisher's 32-byte Ed25519 public key (64 lowercase hexadecimal characters). No publisher key is embedded or silently trusted.
- The controller synchronously persists the signed owner decision. The Activity requests foreground activation; the service posts its notification first and verifies the relevant signed consent before starting the native host. Invalid, missing or expired consent fails closed.
- On process recovery, only the previously accepted, still-valid storage offer and exact publisher pin are eligible for restoration. Network-only participation never resumes automatically; it requires another explicit owner action.
- Revoke is handled by the foreground service that owns the Swarm. It clears both network and storage consent, stops the native host, then deletes only the app-private ciphertext shard directory; the app root and identity key are retained. A signed revocation notice is queued locally; remote receipt or deletion is not presumed.
- If battery drops below the signed 35% floor, the service stops the Swarm and pauses serving without revoking consent or deleting shards. It resumes only after battery recovers above the floor and the signed offer is reverified.
- The screen exposes the local PeerID/listener address, authenticated remote PeerIDs and connection count. It accepts either a complete peer multiaddress for direct dialing or `tor://<56-character-v3-onion>.onion/<PeerID>` for a Tor-only dial. A connection is not counted as a replica or admitted device.

## Resource and data policy

- Ciphertext-only storage; maximum total per device is 500,000 bytes (0.5 MB decimal).
- CPU and memory compute opt-in remain zero; received fragments are opaque data and are never executed.
- The app does not request access to personal files, contacts, messages, microphone, camera, or location.
- Android package installation still uses the platform installer; IAOGPT does not silently install itself.
- The Rust Swarm is now owned by a non-exported Android foreground service using the Android 14+ specialUse service type and a persistent, low-importance notification. The Activity transfers native-host ownership to the service after explicit owner activation; dialing and status requests are routed to that service.
- The service restores only the existing signed owner offer and fails closed if consent, quota, storage root or publisher pin cannot be verified. No boot receiver or silent enrollment is installed. The owner can stop/revoke participation from the app.
- Tor onion dialing uses the local Orbot SOCKS5 proxy at `127.0.0.1:9050`; Orbot must already be running. The app creates a loopback-only TCP bridge, sends the onion hostname as SOCKS5 DOMAINNAME (remote DNS), and asks libp2p to dial the local bridge with the pinned PeerID. There is no clear-net fallback for a `tor://` dial. Direct multiaddresses remain direct P2P connections; Tor is not silently imposed on them.
- Battery-limit pause closes local Tor bridges; after battery recovery, the owner can issue the onion dial again.
- Android may still stop the process after force-stop, user stop, OEM battery restrictions, reboot, or policy enforcement. This is a persistent foreground-service design, not a guarantee of uninterrupted 24/7 execution. A physical-device lifecycle and reconnect qualification remains required.
- Google Play distribution of a specialUse foreground service requires policy review/declaration. The debug artifact is not a Play-ready release.

## Local-network peer discovery (mDNS)

When the owner explicitly starts the network-only foreground service, the Rust/libp2p Swarm advertises and discovers compatible peers on the same multicast-capable LAN using mDNS. Android declares `CHANGE_WIFI_MULTICAST_STATE` and holds a Wi-Fi multicast lock only while the consented node is active; the lock is released on pause, consent expiry/revocation, or service destruction. Discovered multiaddresses are transient hints: they are not written to the bootstrap cache, do not grant identity admission or capabilities, and are dialed only through the authenticated libp2p transport. The self-certifying IAOGPT challenge remains a separate identity check.

mDNS is a local-link mechanism only. It does not discover peers across the public Internet, mobile carrier networks, VPN isolation, or networks that block multicast. Internet-scale discovery still requires multiple independently operated, replaceable bootstrap/relay paths or an already connected peer-exchange graph. No central rendezvous service is introduced or required by this LAN feature.

## Native bridge

`RustEdgeP2PTransport` calls the UniFFI-generated Rust API for start, direct dial/bootstrap, status, storage enable/disable, shard store/fetch and signed receipt verification. CI generates Kotlin bindings, cross-compiles `arm64-v8a` and `x86_64`, verifies both native libraries are packaged in the APK, and assembles the Android app.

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

The manual workflow .github/workflows/android-signed-release.yml builds and
verifies a signed APK and AAB only when the repository owner supplies the
protected Actions secrets ANDROID_KEYSTORE_BASE64,
ANDROID_KEYSTORE_PASSWORD, ANDROID_KEY_ALIAS, and ANDROID_KEY_PASSWORD.
The workflow uploads qualification artifacts; it does not publish to Google
Play or another store. No signing key or credentials are present in this PR.

## Independent-network qualification

See [ADR-018](../../docs/ADR-018-two-device-independent-network-qualification.md). The app now exposes owner-consent, foreground-service, peer-dial and status controls needed to conduct the test. No physical two-phone result, public reachability, relay/NAT traversal or global mesh population is claimed until the signed evidence bundle is produced.
