# IAOGPT standalone P2P node deployment

Status: daemon source and container recipe added; external deployment and independent-network qualification remain pending.

## What this runs

The iaogpt-edge-node executable is an operator-controlled Linux qualification/peer-daemon target built from the same Rust/libp2p core as the Android edge client. IAOGPT's mobile client scope is Android only; no iOS client or iOS node is part of this design. The daemon exposes a separate minimal HTTP health/identity listener for local operations, not as a required central API. It uses TCP + QUIC, Noise, Yamux, Identify, Ping, Kademlia and the /iao/federation/1.0.0 shard protocol already implemented by the shared core.

This is not a legacy web replica shim. Its libp2p Swarm is a separate long-running process. /health/live, /health/ready and /fed/v1/identity report process status, opt-in storage status and its actual PeerID.

## Required configuration

- IAO_NODE_IDENTITY_SEED_HEX: externally provisioned 32-byte Ed25519 seed, exactly 64 hex characters. Keep it in the host secret manager; never commit it. Reuse the same secret across restarts to preserve PeerID.
- IAO_STATE_DIR: persistent writable volume. Default /var/lib/iao-edge.
- IAO_P2P_TCP_LISTEN: default /ip4/0.0.0.0/tcp/4001.
- IAO_P2P_QUIC_LISTEN: default /ip4/0.0.0.0/udp/4001/quic-v1.
- IAO_P2P_PUBLIC_MULTIADDR: optional externally reachable multiaddr ending in this node's /p2p/<PeerID>; advertise only after verifying host firewall/NAT mapping.
- IAO_BOOTSTRAP_PEERS: optional comma-separated complete multiaddrs of independently operated peers.
- IAO_EDGE_STORAGE_CONSENT=true: explicit operator opt-in to store opaque encrypted fragments. Without it, inbound storage remains disabled.
- IAO_EDGE_STORAGE_QUOTA_BYTES: 1–500000, only used after opt-in.
- IAO_EDGE_TRUSTED_MANIFEST_KEY_HEX: pinned 32-byte publisher Ed25519 public key, required after opt-in.
- PORT: HTTP health port, default 8080.

The daemon never generates or prints the identity seed. It does not execute received content, decrypt shards, or access personal data. Storage is limited to the configured quota, with a hard 500,000-byte ceiling.

## Container

Build from the repository root:

    docker build -f mobile/rust/edge-core/Dockerfile.node -t iaogpt-edge-node:qualification .

Run with a persistent host volume and the required secret environment variables. Publish HTTP 8080/tcp, P2P 4001/tcp, and P2P 4001/udp. Permit inbound P2P traffic in the host firewall. A container platform that exposes only HTTP behind a reverse proxy cannot serve as a directly dialable libp2p peer on these ports.

## Qualification

1. Start node A on an externally reachable host with stable identity and persistent volume.
2. Record A's actual PeerID and externally mapped TCP/QUIC multiaddr; verify from a second network.
3. Start node B on a different host/network with a different identity and its own persistent volume.
4. Configure B to bootstrap to A; confirm each observed authenticated PeerID.
5. Enable storage on B only after explicit operator consent and publisher-key pin.
6. Send a signed AES-256-GCM test shard from A to B; verify B's durable write receipt against B's authenticated PeerID.
7. Fetch the exact ciphertext, compare SHA-256 and length, restart B and repeat, then revoke B's consent and verify it refuses new stores.

CI loopback tests do not replace these steps. No physical or independent-network result is claimed by this document.

## Hosting invariant

IAOGPT runtime is self-hosted and peer-to-peer. Do not use an HTTP-only managed web-service platform as a libp2p peer. Each participating mobile node is an Android device; optional operator-run qualification peers use the same open P2P protocol. Every peer requires Tor onion transport where direct TCP reachability is unavailable, persistent local state, stable cryptographic identity, and verified peer connectivity. No single hosting provider is a mandatory network dependency.
