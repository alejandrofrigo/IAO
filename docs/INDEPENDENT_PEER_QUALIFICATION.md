# Independent public-peer qualification (operator-run)

This is an opt-in, one-shot test using two independently controlled devices. It does not start, stop, or reconfigure IAOGPT recurring workflows. GitHub Actions is not a peer. No hosted coordinator or hosted relay is used.

## What it qualifies

- A direct libp2p Noise-authenticated connection to a literal globally routable IP. Loopback, private, link-local and multicast target addresses are rejected.
- A fresh challenge-bound Ed25519 identity descriptor bound to the remote libp2p PeerID.
- Explicit storage consent and a quota in that signed descriptor.
- An AES-256-GCM ciphertext shard, publisher-signed manifest and peer-signed durable receipt.
- A locally signed proof envelope that can be checked offline.

A network transcript cannot by itself prove that two machines have different owners. Both operators must separately attest to control of their respective devices. This first run does not prove long-term uptime, recovery after loss of both devices, or worldwide autonomy.

## Device B — storage peer

First, Device A exports its publisher public key from its private seed:\n\n    cargo run --release --manifest-path mobile/rust/edge-core/Cargo.toml --bin iaogpt-peer-qualification -- --publisher-key\n\nDevice A shares only that printed public key with Device B. Build the existing standalone peer on the operator's own supported host:

    cargo build --release --manifest-path mobile/rust/edge-core/Cargo.toml --features server-node --bin iaogpt-edge-node

Set these values locally; never commit secrets:

- IAO_NODE_IDENTITY_SEED_HEX: a securely generated private 32-byte Ed25519 seed, retained by this operator.
- IAO_EDGE_NETWORK_CONSENT=true
- IAO_EDGE_STORAGE_CONSENT=true
- IAO_EDGE_STORAGE_QUOTA_BYTES: explicit quota from 1 to 500000 bytes.
- IAO_EDGE_TRUSTED_MANIFEST_KEY_HEX: publisher public key printed by Device A before this peer is started.
- IAO_STATE_DIR: operator-controlled persistent directory.
- IAO_P2P_TCP_LISTEN=/ip4/0.0.0.0/tcp/4001
- IAO_P2P_QUIC_LISTEN=/ip4/0.0.0.0/udp/4001/quic-v1

Run the binary directly. The operator makes TCP/UDP reachable on their own network (router port-forward or globally routable IPv6). No hosted relay is assumed. The public multiaddress is /ip4/PUBLIC_IP/tcp/4001/p2p/PEER_ID; obtain PEER_ID from the startup log. Share this address and the publisher public key with Device A over a channel chosen by both operators.

The peer refuses to run without explicit network consent. Storage remains disabled unless storage consent, quota and the pinned publisher key are supplied.

## Device A — source/qualification peer

Set locally:

- IAO_EDGE_NETWORK_CONSENT=true
- IAO_NODE_IDENTITY_SEED_HEX: a different private 32-byte Ed25519 seed from Device B.
- IAO_QUALIFICATION_TARGET_MULTIADDR: Device B's public multiaddress.
- IAO_QUALIFICATION_OUTPUT: path for the proof JSON.

Run:

    cargo run --release --manifest-path mobile/rust/edge-core/Cargo.toml --bin iaogpt-peer-qualification

The program generates a fresh encrypted test shard, challenges the remote identity, requires its signed storage-consent descriptor, transfers the shard, verifies the replica receipt, and writes a signed proof file. It does not export the encryption key or plaintext.

## Offline proof check

    cargo run --release --manifest-path mobile/rust/edge-core/Cargo.toml --bin iaogpt-peer-qualification -- --verify iao-independent-peer-proof.json

A valid result means the source proof signature, remote challenge descriptor and remote durable receipt signatures verify. It does not replace the two operators' attestations or independent inspection of the device/network context.

## Evidence handling

Keep the proof JSON, both operator attestations, exact software commit, timestamps and offline verifier output together. Do not publish identity seeds, encryption keys, plaintext, private addresses or private data. Repeat after restarting the replica to qualify persistence; the first run proves only a successful signed remote storage receipt at that time.
