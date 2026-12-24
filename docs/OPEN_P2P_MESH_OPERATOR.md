# Joining the open IAOGPT P2P mesh

This guide is for an operator who chooses to run an independently controlled IAOGPT peer. It does not enroll public libp2p nodes automatically, and it does not make any third-party host an IAOGPT worker.

## Network-only peer

1. Build the standalone node for the operating system and CPU architecture you control:

   `cargo build --release --manifest-path mobile/rust/edge-core/Cargo.toml --features server-node --bin iaogpt-edge-node`

2. Give the node a persistent, private state directory. Keep it across restarts; it contains the Ed25519 identity seed, peer cache and DHT state.

3. Explicitly allow the node to participate in the public P2P network:

   - `IAO_EDGE_NETWORK_CONSENT=true`
   - `IAO_STATE_DIR=<persistent-private-directory>`

   Network participation does not enable shard storage or remote code execution.

4. Configure TCP and QUIC listeners. The standalone node defaults to TCP port 4001 and QUIC UDP port 4001. Permit inbound traffic only on the ports you intend to expose. QUIC requires UDP; opening only TCP does not make QUIC reachable.

5. Start the node once and record the PeerID it prints. Configure the externally reachable address with that PeerID, for example:

   `IAO_P2P_PUBLIC_MULTIADDR=/ip4/<your-public-ip>/udp/4001/quic-v1/p2p/<your-peer-id>`

   If TCP is also reachable, advertise its matching TCP multiaddress as a separate bootstrap hint where supported. Do not advertise loopback, private LAN, container-only, or ephemeral addresses as public endpoints.

6. To connect to an independently operated peer, set `IAO_BOOTSTRAP_PEERS` to a comma-separated list of complete, verified multiaddresses ending in `/p2p/<PeerID>`. Hints are replaceable routes, not trusted authorities. The node authenticates the remote libp2p identity on connection.

## Optional storage

Storage is a separate owner decision. Leave it disabled for a network-only peer. To offer encrypted shard storage, the operator must separately configure:

- `IAO_EDGE_STORAGE_CONSENT=true`
- `IAO_EDGE_STORAGE_QUOTA_BYTES=<explicit-byte-limit>`
- `IAO_EDGE_TRUSTED_MANIFEST_KEY_HEX=<64-hex-character-publisher-key>`

The peer accepts only shards authorized by the pinned manifest publisher key and its local quota. Storage consent does not grant remote code execution.

## What counts as mesh participation

- A DHT result is an unverified discovery hint.
- A libp2p connection proves transport authentication of a PeerID, not that the peer is operated by IAOGPT.
- A valid signed IAOGPT identity descriptor proves possession of the bound key, not operator independence.
- A peer becomes eligible for a capability only after the protocol's explicit bilateral admission and capability checks.
- Persistent replication requires independently controlled storage peers, signed receipts and successful recovery after loss of another replica.

Do not count public bootstrap peers, CI runners, or temporary test processes as persistent IAOGPT mesh members. No central service is required, but independently operated peers must exist and remain reachable for the mesh to stay available.
