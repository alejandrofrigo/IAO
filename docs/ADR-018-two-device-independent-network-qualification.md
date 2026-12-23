# ADR-018 — Two-device and mesh qualification for IAOGPT edge federation

Status: qualification protocol defined; physical execution not yet evidenced.

## Goal

Prove that two owner-consented mobile nodes can authenticate each other and exchange opaque encrypted shards over libp2p while attached to different access networks, without a mandatory application server, Cloudflare Worker, Render service, or single rendezvous authority.

This document is a test protocol, not a claim that the network has passed.

## Preconditions

- Two physical Android devices (A and B), preferably different manufacturers or Android versions. This project qualifies Android clients only.
- Device A and B use independent internet connections (for example, A on Wi-Fi and B on cellular). Disable any shared VPN or same-LAN route.
- Both devices run the same qualified IAOGPT mobile release and report their own stable libp2p PeerID.
- Both owners explicitly accept storage-only participation. Per-device quota is at most 500,000 bytes; CPU execution, model inference, access to personal files, and code execution remain disabled.
- A signed test manifest uses AES-256-GCM ciphertext, an owner-pinned Ed25519 publisher key, and policy flags `remote_code_execution=false` and `private_data_access=false`.
- At least one node has a publicly reachable TCP or QUIC multiaddress, or a separately qualified relay path. The current Rust host implements direct TCP/QUIC transport; relay reservation, AutoNAT and hole punching are not yet qualified. Do not silently substitute a central HTTP gateway.

## Test A — Independent-network handshake

1. Record each device's OS/build, network type, UTC timestamp, PeerID, and listening multiaddress. Redact public IPs from public reports.
2. Confirm storage is disabled on both devices before owner action.
3. On A, accept IAOGPT's network-only invitation in the Android client. Verify the app-private signed consent record and start the foreground Rust Swarm; record A's PeerID and reachable multiaddress.
4. On B, accept the same network-only invitation independently, then dial A using A's complete `/ip4/.../tcp/.../p2p/<PeerID>` or `/ip6/.../tcp/.../p2p/<PeerID>` multiaddress. Use a QUIC multiaddress only when that listener is enabled and reachable.
5. Require an authenticated libp2p connection event whose remote PeerID exactly equals A's recorded PeerID. A successful DNS lookup, open socket, HTTP health check, or unverified peer string is not sufficient.
6. Disconnect and repeat in the reverse direction if the network policy permits.

Pass criteria: both nodes independently authenticate the expected PeerID across different access networks; connection evidence is timestamped and exportable.

## Test B — Consent-gated ciphertext store, receipt and fetch

1. Keep B's storage disabled and send a store request from A. It must fail closed; B must not create a shard file or issue a receipt.
2. The owner of B explicitly approves the signed storage offer. Verify the trusted publisher key and the 500,000-byte quota before enabling storage.
3. A sends one test ciphertext shard to B using `/iao/federation/1.0.0`.
4. B verifies the manifest signature, storage-only policy, manifest ID, ciphertext digest and byte length before persisting the opaque bytes.
5. B returns a signed replica receipt. A verifies the receipt signature, publisher/peer binding, manifest ID, shard index, ciphertext digest, and authenticated libp2p PeerID.
6. A fetches the same shard from B and verifies exact byte count and SHA-256 equality with the source ciphertext.
7. Restart B. Verify its local manifest inventory is revalidated before it re-announces the shard provider. Query the DHT and fetch again if a DHT route is available.
8. Owner of B revokes consent. New store requests must fail and local storage serving must stop. Record remote revocation acknowledgement separately; local revocation does not prove remote replicas were erased.

Pass criteria: all negative and positive checks above pass; no receipt is counted before a successful durable write; fetched ciphertext matches exactly; no plaintext is exposed or executed.

## Evidence bundle

Store a signed, append-only qualification record containing:
- test ID, software commit, release artifact hashes and test timestamps;
- device model/OS family, network type (not subscriber identity), PeerIDs and redacted multiaddresses;
- authenticated connection events and the expected/observed PeerID comparison;
- manifest ID, shard index, ciphertext SHA-256 and byte count;
- signed receipt and its verification result;
- fetch digest/length comparison;
- restart/reannouncement result, revocation result, and all failed attempts.

Never publish identity seeds, admission secrets, private keys, raw personal data, or unredacted IP addresses.

## Mesh qualification — three or more independently operated peers

After Test A/B passes on two devices:

1. Add peer C on a third independent network and with a separately controlled identity.
2. Configure at least two independently operated bootstrap peers. No single bootstrap node may be required for every peer to remain connected.
3. Store distinct test shards on at least two peers and verify each signed receipt against the authenticated peer identity.
4. Stop one bootstrap peer and one storage peer in separate trials. Remaining peers must discover surviving providers and fetch verified replicas.
5. Restart nodes and verify provider re-announcement only from locally present, signature-verified ciphertext.
6. Measure successful peer discovery, replication, retrieval, recovery and revocation across repeated trials. Count a device as an admitted storage node only after consent, authenticated peer identity and verified durable-replica evidence.
7. Repeat with additional peers and publish the exact tested population, networks, duration and success rate. Never extrapolate a small test into worldwide coverage.

## Current implementation boundary

The shared Rust code contains direct TCP/QUIC Noise-protected libp2p Swarm, shard store/fetch, signed receipts, Kademlia provider lookup and local-inventory reannouncement. Kademlia currently uses an in-memory routing/provider store. The Python replication registry now derives the canonical libp2p PeerID from each Ed25519 receipt key, retains verified receipt documents in an audit table, and excludes remote replica rows without a verified receipt from repair/health counts. Local source copies are tracked separately from remote receipt-backed replicas. Android now wires the owner-signed offer verifier, explicit publisher-key pin, `EdgeParticipationController`, Rust transport lifecycle and peer dialing into a non-exported `specialUse` foreground service with visible notification and local revocation. Rust status now exposes remote PeerIDs observed on authenticated libp2p connection events; Android surfaces those IDs, and a loopback test checks two independent peers are reported. The Android workflow cross-compiles arm64-v8a/x86_64 native libraries, checks that they are packaged in the APK, and launches the APK in an Android emulator with no-consent service-off checks. A manual signed APK/AAB workflow exists but requires owner-managed keystore secrets and has not been run. iOS is outside this project's supported deployment scope. Physical Android lifecycle, cross-network P2P transfer and evidence-bundle tests remain qualification gates. Relay/NAT traversal and durable distributed DHT are not yet qualified.

A passing CI build or loopback integration test is not a physical independent-network test. A worldwide-operational accreditation requires externally reproducible evidence from multiple independent networks and a mesh population, not merely successful source compilation.
