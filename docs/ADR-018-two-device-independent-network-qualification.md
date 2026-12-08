# ADR-018 — Android independent-network and mesh qualification

- **Status:** Test protocol defined; physical execution not yet evidenced.
- **Scope:** Android only. iOS devices and workflows are not part of this qualification.

## Goal

Prove that owner-consented Android nodes authenticate one another and exchange opaque encrypted shards over libp2p across independent access networks, without a mandatory application server, Cloudflare Worker, Render service or single rendezvous authority.

This document defines a test; it does not claim that the network has passed.

## Preconditions

- Two physical Android devices running the same qualified IAOGPT release.
- Independent Internet connections (for example, one Wi-Fi and one cellular); no shared LAN/VPN path.
- Each device reports a stable libp2p PeerID and a reachable TCP/QUIC multiaddress or a separately qualified relay/Tor route.
- Both owners explicitly accept the exact resource offer. Storage is capped at 500,000 bytes per device. Network transfer and battery permissions are separate opt-ins. CPU execution, inference, personal-data access and code execution remain disabled.
- A signed test manifest uses AES-256-GCM ciphertext and a pinned Ed25519 publisher key, with remote_code_execution=false and private_data_access=false.

## Test A — Independent-network handshake

1. Record software commit, release artifact hash, device model/Android version, network class, UTC timestamp, PeerID and redacted multiaddress.
2. Confirm storage is disabled before owner consent.
3. Start the native Swarm on both devices.
4. Dial using a complete peer multiaddress or an explicitly configured onion URI.
5. Require a libp2p authenticated connection event whose remote PeerID exactly matches the expected identity.
6. Repeat in the reverse direction where network policy permits.

**Pass:** both devices authenticate the expected PeerID across different access networks. DNS resolution, open sockets, HTTP health checks or unverified peer strings do not count.

## Test B — Consent-gated ciphertext store, receipt and fetch

1. With storage disabled on B, send a store request from A. It must fail closed; B must not create a shard or issue a receipt.
2. The owner of B approves the signed storage offer and verifies the publisher key and 500,000-byte quota.
3. A sends one ciphertext shard to B over the IAOGPT federation protocol.
4. B verifies manifest signature, policy, manifest ID, digest and byte length before durable storage.
5. B returns a signed receipt. A verifies the receipt against the authenticated libp2p PeerID, manifest, shard index, digest and size.
6. A fetches the shard from B and verifies exact byte count and SHA-256 equality.
7. Restart B. Verify its local manifest inventory and ciphertext again, reconnect bootstrap peers, reannounce the provider and fetch again.
8. B's owner revokes participation. B must stop serving and erase local ciphertext. Record remote deletion acknowledgements separately; local revocation does not prove remote replicas were erased.

**Pass:** every negative and positive check succeeds, no receipt precedes durable storage, fetched ciphertext matches exactly, and no plaintext is exposed or executed.

## Evidence bundle

Store a signed, append-only qualification record containing test ID, software/artifact hashes, timestamps, device/Android build, network class, PeerIDs, redacted multiaddresses, authenticated connection events, manifest ID, shard index, ciphertext digest/size, signed receipt, fetch comparison, restart/recovery and revocation results. Never publish identity seeds, private keys, admission secrets, personal data or unredacted IP addresses.

## Mesh qualification — three or more independent peers

After Tests A and B pass:

1. Add peer C on a third independently administered network and identity.
2. Configure at least two independently operated bootstrap peers.
3. Store test shards on at least two peers and verify each receipt against its authenticated PeerID.
4. Stop one bootstrap peer and one storage peer in separate trials. Remaining peers must discover surviving providers and fetch verified replicas.
5. Restart nodes and verify provider re-announcement only from signed manifests and locally present ciphertext.
6. Repeat recovery and revocation trials; publish exact tested population, regions, duration and success rate.

## Current implementation boundary

The Rust source includes TCP/QUIC Noise-protected libp2p, shard store/fetch, signed receipts, Kademlia provider lookup and local-inventory re-announcement. Kademlia currently uses an in-memory routing/provider store. Android has a foreground service, Keystore-protected identity, signed offer verifier, owner consent, local ciphertext vault and direct peer/Tor dialing. Bootstrap retry and durable local inventory recovery are implemented in source but still require CI and physical qualification.

No physical two-phone result, independent-network mesh, public reachability, relay/NAT traversal or global Android population is claimed. Worldwide accreditation requires reproducible evidence from multiple independent networks and a measured mesh population, not source compilation alone.
