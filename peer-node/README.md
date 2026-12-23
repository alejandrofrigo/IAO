# IAOGPT independent persistent peer

## Permanent sovereignty invariant

IAOGPT must never depend on centralized infrastructure, authority, provider, hosted service, single point of control, or any particular operating system. Linux, macOS, Windows, and other compatible environments are optional execution targets; Linux and systemd are not requirements. GitHub and CI runners are temporary development/build conveniences only, never IAOGPT runtime or network authority. Every PR and release must comply with [`docs/SOVEREIGN_DECENTRALIZATION_INVARIANT.md`](../docs/SOVEREIGN_DECENTRALIZATION_INVARIANT.md). A platform-specific service file below is an optional convenience, not a required deployment path.

This is an operator-run libp2p storage peer. It is not a hosted service, GitHub runner, central coordinator, or Cloudflare tunnel. Each operator runs the daemon on a computer they control and keeps its state directory on durable local disk.

## Supported operator platforms

The standalone Rust peer binary is built for Linux x86_64, macOS Apple Silicon (aarch64), and Windows x86_64.

Build from the repository root on the target machine:

```sh
cargo build --release --manifest-path mobile/rust/edge-core/Cargo.toml --features server-node --bin iaogpt-edge-node
```

The binary is at `mobile/rust/edge-core/target/release/iaogpt-edge-node` (add `.exe` on Windows). The `server-node` feature enables the standalone server role and its larger, explicitly configured storage quota; mobile builds keep their smaller device quota.

## First start and persistent identity

Choose a durable directory owned by the operator. On first start the daemon creates `identity.seed` there using the operating system random generator, writes it with restrictive permissions, and reuses it on every restart. It never rotates a malformed or missing existing identity silently. Back up this directory securely; losing it changes the peer identity.

Set the variables from `peer-node/peer.env.example` in the operator's local environment:

- `IAO_STATE_DIR`: absolute durable state path.
- `IAO_EDGE_NETWORK_CONSENT=true`: explicit permission to expose this peer to the P2P network.
- `IAO_EDGE_STORAGE_CONSENT=true`: only if the operator explicitly agrees to store encrypted shards. Default is disabled.
- `IAO_EDGE_STORAGE_QUOTA_BYTES`: operator-selected quota, up to 10 GiB for this standalone server binary.
- `IAO_EDGE_TRUSTED_MANIFEST_KEY_HEX`: exact 32-byte publisher key the operator chooses to trust for shard writes. It is not supplied by a central authority.
- `IAO_BOOTSTRAP_PEERS`: optional comma-separated multiaddresses of peers obtained directly from other operators. These are replaceable entry hints, not trusted authorities.

### Linux (optional)

This is one optional operating environment, not a prerequisite. Install the binary at `/usr/local/bin/iaogpt-edge-node`, create the `iaogpt` service account, copy `peer-node/peer.env.example` to `/etc/iaogpt/peer.env`, set the operator's values, and install `peer-node/iaogpt-edge-node.service` as a systemd unit. Then enable and start that unit using the host's normal system administration process.

### macOS

Build natively or use the macOS artifact. In Terminal, export the same environment variables with `IAO_STATE_DIR` set to a durable path such as `$HOME/Library/Application Support/IAOGPT/peer-state`, then run the binary. For unattended operation, the operator may register the same command as a user LaunchAgent. No cloud account or SSH deployment controller is required.

### Windows

Build natively or use the Windows artifact. In PowerShell, set the same environment variables, using a durable path such as `$env:LOCALAPPDATA\IAOGPT\peer-state`, then run `iaogpt-edge-node.exe`. For unattended operation, the operator may register the command in Windows Task Scheduler under their own account.

## Public reachability

For direct public DHT server participation, the operator must allow inbound TCP 4001 and UDP 4001 (QUIC) in the local firewall; if behind a router, forward those ports to this machine; and exchange the resulting full multiaddress with at least one independently operated peer as an initial discovery hint.

The first two operators can exchange addresses out of band. After connection, libp2p Identify and Kademlia discovery can expand the peer view. A DHT cannot bootstrap an isolated node from zero information: it needs at least one reachable peer hint or local discovery. No single bootstrap provider is privileged or mandatory; operators can supply multiple independent hints.

If inbound public connectivity is unavailable, the node can still operate as a client and can use a relay only when the operator chooses an independently controlled relay. It must not be counted as a publicly reachable server peer until direct reachability is verified.

## Consent and proof

Network participation and storage participation are separate opt-ins. Storage is disabled by default. The node stores opaque encrypted shards only, enforces the operator's quota, verifies the publisher signature and content hash, and persists data under `IAO_STATE_DIR/replicas`.

A process being alive, a port being configured, or a DHT candidate being found does not prove a persistent peer. Qualification requires two separately operated nodes, authenticated public connections, explicit bilateral consent, a signed storage receipt, a restart of the storage peer, and successful retrieval after the source is offline. Keep independent operator attestations.

## No provider dependency

GitHub may distribute source and optional build artifacts, but it does not run the peer. No SSH host secrets, `DEPLOY_HOST`, `DEPLOY_USER`, `DEPLOY_KEY`, `DEPLOY_KNOWN_HOSTS`, `STATE_VOLUME`, Cloudflare, Render, or other hosted coordinator is required by this standalone peer path. Operators supply their own hardware, durable disk, network connection, and consent.
